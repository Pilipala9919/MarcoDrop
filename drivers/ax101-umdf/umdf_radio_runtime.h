/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef MARCODROP_UMDF_RADIO_RUNTIME_H
#define MARCODROP_UMDF_RADIO_RUNTIME_H

#include "umdf_platform.h"
#include "../ax101/board_policy.h"
#include "../ax101/awdl_mac.h"
#include "../ax101/discovery_announce.h"
#include "../ax101/peer_datagram.h"
#include "../ax101/peer_port_io.h"
#include "../ax101/discovery_lease.h"

#ifndef MARCO_STATUS_CANCELLED
#define MARCO_STATUS_CANCELLED ((int32_t)0xc0000120u)
#define MARCO_STATUS_RETRY ((int32_t)0xc000022du)
#define MARCO_STATUS_SHARING_VIOLATION ((int32_t)0xc0000043u)
#define MARCO_STATUS_INTEGER_OVERFLOW ((int32_t)0xc0000095u)
#define MARCO_STATUS_BUFFER_TOO_SMALL ((int32_t)0xc0000023u)
#define MARCO_STATUS_INVALID_DEVICE_STATE ((int32_t)0xc0000184u)
#define MARCO_STATUS_REVISION_MISMATCH ((int32_t)0xc0000059u)
#define MARCO_STATUS_MEMORY_NOT_ALLOCATED ((int32_t)0xc00000a0u)
#endif

typedef enum {
    MarcoUmdfFaultStageNone = 0,
    MarcoUmdfFaultStagePowerCmd = 1,
    MarcoUmdfFaultStagePhyCmd = 2,
    MarcoUmdfFaultStageMacCmd = 3,
    MarcoUmdfFaultStageDiscoveryStaCfg = 4,
    MarcoUmdfFaultStageDiscoveryQueueCfg = 5,
    MarcoUmdfFaultStageDiscoverySubmit = 6,
    MarcoUmdfFaultStagePeerSubmit = 7,
    MarcoUmdfFaultStageTxCompletion = 8,
    MarcoUmdfFaultStageRxDrain = 9,
    MarcoUmdfFaultStageRegOrRfKill = 10
} MarcoUmdfFaultStage;

typedef enum {
    MarcoUmdfFaultReasonNone = 0,
    MarcoUmdfFaultReasonFwErrorNotif = 1,
    MarcoUmdfFaultReasonMalformedReply = 2,
    MarcoUmdfFaultReasonFwFlagsOrStatus = 3,
    MarcoUmdfFaultReasonQueueOutOfRange = 4,
    MarcoUmdfFaultReasonQueueInUse = 5,
    MarcoUmdfFaultReasonCommandRejected = 6,
    MarcoUmdfFaultReasonHostQ0AckFailed = 7,
    MarcoUmdfFaultReasonSequenceMismatch = 8,
    MarcoUmdfFaultReasonCommandTimeout = 9,
    MarcoUmdfFaultReasonTxCompletionRejected = 10,
    MarcoUmdfFaultReasonTxCompletionTimeout = 11,
    MarcoUmdfFaultReasonRegulatoryRevoked = 12,
    MarcoUmdfFaultReasonPoweredOffOrHwError = 13,
    MarcoUmdfFaultReasonPrepareOrSubmitError = 14
} MarcoUmdfFaultReason;

typedef struct {
    uint32_t faultStage;
    uint32_t faultReason;
    int32_t lastFaultStatus;
    uint8_t cmdGroup;
    uint8_t cmdOpcode;
    uint8_t cmdSeq;
    uint8_t grantStageBefore;
    uint16_t replyPayloadBytes;
    uint16_t queueNumber;
    uint16_t queueFlags;
    uint16_t queueWritePtr;
    uint16_t queueReserved;
    uint8_t deviceStopped;
    uint8_t platformMccSource;
    uint8_t platformSarState;
    uint8_t windowsGeoConflict;
    uint16_t platformMccRaw;
    uint16_t windowsGeoRaw;
    uint16_t rxMpduPackets;
    int32_t stopCleanupStatus;
    uint32_t unreleasedAwePages;
} MarcoUmdfDiagnostics;

enum {
    MarcoUmdfRtInactive = 0,
    MarcoUmdfRtControl = 1,
    MarcoUmdfRtListening = 2,
    MarcoUmdfRtFault = 3,
    MarcoUmdfRtPhy = 4
};

enum {
    MarcoUmdfSetupNone = 0,
    MarcoUmdfNoUsableChannel = 1,
    MarcoUmdfPlatformUnresolved = 2,
    MarcoUmdfPassiveChannelsOnly = 3,
    MarcoUmdfAddressUnavailable = 4,
    MarcoUmdfListenerAbiUnavailable = 5,
    MarcoUmdfConfiguring = 6,
    MarcoUmdfPhyAbiUnavailable = 7,
    MarcoUmdfCurrentProfileUnavailable = 8
};

enum {
    MarcoUmdfInitNotRun = 0,
    MarcoUmdfInitNeedsPlatformNvm = 1,
    MarcoUmdfInitExchangeFailed = 2,
    MarcoUmdfInitNvmRead = 3
};

typedef enum {
    MarcoUmdfSendAnnouncement = 0,
    MarcoUmdfSendProbe,
    MarcoUmdfSendGroupProbe,
    MarcoUmdfSendNeighborAnswer,
    MarcoUmdfSendSynAck,
    MarcoUmdfSendUnicast,
    MarcoUmdfSendGroup,
    MarcoUmdfSendSelectedSyn,
    MarcoUmdfSendSelectedAck
} MarcoUmdfFramePurpose;

typedef struct {
    uint32_t phase;
    int32_t status;
    uint64_t generation;
    uint32_t irqRxBatches, packets, awdlActions, awdlIpv6, txNotifications, regulatoryChanges;
    uint32_t channel, allowedSocial20;
    uint32_t setupReason;
    int32_t platformStatus;
    uint32_t powerState;
    int32_t temperatureC;
    uint32_t discoverySubmitted, discoveryReclaimed, discoverySuccessful, discoveryState;
    uint32_t peerRetunes, crossBandRetunes, dataSubmitted, dataReclaimed;
    uint32_t unicastReported, groupReported, confirmedProbes, solicitedAnswers, portBindings, portBound;
    uint32_t bootstrapOpens, tcpHandshakes, tcpSynAckReported, bootstrapActive;
} MarcoUmdfRuntimeObservation;

typedef struct {
    uint32_t initResult;
    int32_t initStatus;
    uint32_t nvmVersion, channels, txChains, rxChains;
    uint32_t appliedTxChains;
    int32_t antennaStatus;
    uint32_t btModules;
    int32_t btStatus;
    uint32_t socXtalUs;
    int32_t socStatus;
    int32_t currentMccStatus;
    MarcoCurrentRegulatory currentMcc;
    uint16_t biosMccApplied;
    uint16_t verifiedDeviceEffectiveDomain;
} MarcoUmdfInitSummary;

typedef struct {
    void *lockContext;
    void (*lock)(void *ctx);
    void (*unlock)(void *ctx);
    MarcoDiscoveryState state;
    uint64_t portEpoch;
    MarcoPeerPort port;
    int cancelling;
} MarcoUmdfDiscoveryLease;

enum {
    MarcoUmdfCooldownSlots = 6u,
    MarcoUmdfAirDiagMagic = 0x4744444du, /* 'MDDG' */
    MarcoUmdfAirDiagVersion = 1u,
    MarcoUmdfMaxPeers = 16u,
    MarcoUmdfDiagPacketSlots = 64u,
    MarcoUmdfMaxUnicastRetries = 24u
};

#pragma pack(push, 1)
typedef struct {
    uint8_t active;
    uint8_t mac[6];
    uint8_t lastChannel;
    uint8_t lastClass;
    uint8_t directMaster;
    uint8_t peerHeight;
    uint8_t reserved0;
    uint16_t countryRaw;
    uint16_t socialBitmap;
    uint16_t sui;
    uint16_t awCounter;
    uint32_t serviceBitmask;
    uint32_t masterMetric;
    uint32_t rxActions;
    uint32_t rxIpv6;
    uint32_t txUnicastAcked;
    uint32_t txUnicastFailed;
    uint32_t rxTcpSegments;
    uint64_t lastSeen100ns;
    uint8_t topMaster[6];
    uint16_t reserved1;
    uint8_t slotChannels[16];
    uint8_t slotClasses[16];
} MarcoUmdfDiagPeerEntry;

typedef struct {
    uint64_t timestamp100ns;
    uint8_t direction;
    uint8_t channel;
    uint8_t operatingClass;
    uint8_t kind;
    uint16_t length;
    uint16_t detail;
    uint8_t peerMac[6];
    uint16_t aux;
    uint8_t head[48];
} MarcoUmdfDiagPacketEntry;

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint8_t txPolicy;
    uint8_t multiPeerMode;
    uint8_t currentChannel;
    uint8_t currentClass;
    uint16_t appliedCountryRaw;
    uint16_t peerCount;
    uint32_t totalDiagPackets;
    uint32_t packetWriteIndex;
    uint32_t unicastRetriesTotal;
    uint32_t autoNaQueuedTotal;
    MarcoUmdfDiagPeerEntry peers[MarcoUmdfMaxPeers];
    MarcoUmdfDiagPacketEntry packets[MarcoUmdfDiagPacketSlots];
} MarcoUmdfAirDiagLog;
#pragma pack(pop)

typedef struct {
    uint8_t active;
    uint8_t tcpCounted;
    uint8_t echoToggle;
    uint8_t dropDiagCount;
    uint8_t hasLastUnicastSeq;
    uint8_t mac[6];
    uint16_t lastUnicastSeq;
    uint16_t countryRaw;
    uint16_t socialBitmap;
    uint16_t sui;
    uint16_t probeCount;
    uint32_t serviceBitmask;
    uint32_t rxActions;
    uint32_t rxIpv6;
    uint32_t txUnicastAcked;
    uint32_t txUnicastFailed;
    uint32_t rxTcpSegments;
    uint64_t lastData100ns;
    uint64_t lastTcp100ns;
    uint64_t nextProbe100ns;
    uint64_t lastUnicastSeq100ns;
    MarcoHeardPeer state;
} MarcoUmdfPeerTableEntry;
#define MARCO_UMDF_UNPROVEN_DWELL_100NS       UINT64_C(20000000)  /* 2.0 s initial unbound dwell */
#define MARCO_UMDF_BOUND_DWELL_100NS          UINT64_C(88000000)  /* 8.8 s post-ND-bind dwell (> 7.1 s iOS 26 browse-to-TCP /Discover) */
#define MARCO_UMDF_UNPROVEN_EXTEND_100NS      UINT64_C(150000000) /* +15.0 s on Share-Sheet mDNS / TCP */
#define MARCO_UMDF_UNPROVEN_MAX_DWELL_100NS   UINT64_C(300000000) /* 30.0 s hard cap without TCP */
#define MARCO_UMDF_PEER_COOLDOWN_100NS        UINT64_C(320000000) /* 32.0 s cooldown for ND-bound peer (covers 3+ background Apple peers) */
#define MARCO_UMDF_UNBOUND_COOLDOWN_100NS     UINT64_C(450000000) /* 45.0 s cooldown for failed-ND distant peer */
#define MARCO_UMDF_COOLDOWN_QUIET_RESET_100NS UINT64_C(33000000)  /* 3.3 s quiet channel (> 3 cycles) clears cooldown */
#define MARCO_UMDF_IDLE_PREEMPT_100NS         UINT64_C(15000000)  /* 1.5 s unbound silent passerby preempt */

typedef struct {
    MarcoTcpProof tcp;
    MarcoOutboundProof outbound;
    uint64_t ownerEpoch, until, nextProbe, nextAnswer, answerUntil;
    uint64_t openedAt100ns, discoveryGraceUntil100ns;
    uint32_t probeFloorGp2;
    uint8_t peer[6];
    uint8_t reported, answered, open, bound, tryGroup, tcpProven, trafficSeen;
} MarcoUmdfPeerProof;

typedef struct {
    uint64_t until100ns;
    uint8_t peer[6];
    uint8_t active;
} MarcoUmdfPeerCooldown;

typedef struct {
    MarcoPeerRadio radio;
    MarcoDiscoveryGrant grant;
    MarcoAwdlPreparedTx prepared;
    uint64_t epochUs, nextMifUs, nextPsfUs, completionDeadline;
    uint16_t frameSequence, dataSequence;
    MarcoUmdfFramePurpose pendingPurpose;
    MarcoUmdfPeerProof proof;
    MarcoUmdfPeerCooldown cooldown[MarcoUmdfCooldownSlots];
    uint64_t lastRotation100ns;
    uint64_t pendingTicket;
    uint64_t retryNotBefore100ns;
    uint8_t pendingDestMac[6];
    uint8_t pendingIpHead[72];
    uint16_t pendingIpBytes;
    uint8_t unicastRetries;
    uint8_t homeMifs;
    uint8_t pendingHomeMif, qualified, pendingTx, clockStarted, cooldownCursor;
} MarcoUmdfDiscoveryRadioTx;

typedef struct {
    MarcoUmdfAweStage stage;
    MarcoQ0Owner q0;
    MarcoUmdfInitSummary init;
    MarcoUmdfRuntimeObservation runtime;
    MarcoBoardPolicy policy;
    MarcoAwdlPhyState phy;
    MarcoAwdlMacState mac;
    MarcoPowerRuntime power;
    MarcoUmdfDiscoveryRadioTx discoveryTx;
    MarcoHeardPeer heardPeer;
    MarcoAwdlRxFilter filter;
    MarcoUmdfDiscoveryLease *lease;
    uint32_t (*peekPendingIrqs)(void *io);
    uint64_t commandDeadline100ns;
    uint64_t clockStamp100ns;
    uint32_t clockGp2;
    uint8_t pendingGroup, pendingOp, pendingSeq;
    uint8_t homeChannel, homeClass;
    uint8_t nicClaimed, dmaExposed, irqArmed;
    uint8_t activePolicy, firstDrain, followChange, clockTried;
    uint8_t cancelRequested;
    uint8_t txPolicy, multiPeerMode;
    uint16_t appliedCountryRaw;
    uint8_t primaryPeerMac[6];
    MarcoUmdfPeerTableEntry peers[MarcoUmdfMaxPeers];
    MarcoUmdfAirDiagLog airDiag;
    MarcoAx101AliveInfo alive;
    uint8_t aliveDelivered;
    uint32_t faultWords[2];
    MarcoUmdfDiagnostics diag;
} MarcoUmdfRadioEngine;

static inline void MarcoUmdfSatInc(uint32_t *v)
{
    if (*v != UINT32_MAX) ++*v;
}

static inline uint64_t MarcoUmdfNow100ns(void *io, const MarcoUmdfBootIoOps *ops)
{
    uint64_t us = ops->nowUs(io);
    return us == UINT64_MAX ? UINT64_MAX : us * 10u;
}

static inline void MarcoUmdfLeaseInit(MarcoUmdfDiscoveryLease *l,
    void *lockCtx, void (*lockFn)(void *), void (*unlockFn)(void *))
{
    memset(l, 0, sizeof(*l));
    l->lockContext = lockCtx;
    l->lock = lockFn;
    l->unlock = unlockFn;
}

static inline void MarcoUmdfLeaseLock(MarcoUmdfDiscoveryLease *l)
{
    if (l && l->lock) l->lock(l->lockContext);
}

static inline void MarcoUmdfLeaseUnlock(MarcoUmdfDiscoveryLease *l)
{
    if (l && l->unlock) l->unlock(l->lockContext);
}

static inline void MarcoUmdfLeaseOpenGeneration(MarcoUmdfDiscoveryLease *l, uint64_t generation)
{
    if (!l) return;
    MarcoUmdfLeaseLock(l);
    MarcoPortDiscard(&l->port);
    MarcoLeaseStart(&l->state, l->cancelling ? 0u : generation);
    MarcoUmdfLeaseUnlock(l);
}

static inline void MarcoUmdfLeaseEndGeneration(MarcoUmdfDiscoveryLease *l)
{
    if (!l) return;
    MarcoUmdfLeaseLock(l);
    MarcoPortDiscard(&l->port);
    MarcoLeaseStop(&l->state);
    MarcoUmdfLeaseUnlock(l);
}

static inline uint64_t MarcoUmdfLeaseUntil(MarcoUmdfDiscoveryLease *l, uint64_t generation, uint64_t now100ns)
{
    uint64_t until = 0;
    if (!l || now100ns == UINT64_MAX) return 0;
    MarcoUmdfLeaseLock(l);
    if (!l->cancelling) until = MarcoLeaseUntil(&l->state, generation, now100ns);
    MarcoUmdfLeaseUnlock(l);
    return until;
}

static inline int MarcoUmdfLeaseOpenFile(MarcoUmdfDiscoveryLease *l, uint64_t *outEpoch)
{
    int ok = 0;
    if (!l || !outEpoch) return 0;
    *outEpoch = 0;
    MarcoUmdfLeaseLock(l);
    if (!l->cancelling && l->state.generation) {
        *outEpoch = l->state.fileEpoch;
        ok = 1;
    }
    MarcoUmdfLeaseUnlock(l);
    return ok;
}

static inline void MarcoUmdfLeaseCloseFile(MarcoUmdfDiscoveryLease *l, uintptr_t fileOwner)
{
    if (!l) return;
    MarcoUmdfLeaseLock(l);
    if (l->state.owner == fileOwner) MarcoPortDiscard(&l->port);
    MarcoLeaseClose(&l->state, fileOwner);
    MarcoUmdfLeaseUnlock(l);
}

static inline int32_t MarcoUmdfLeaseRenewFile(MarcoUmdfDiscoveryLease *l,
    uintptr_t fileOwner, uint64_t fileEpoch, uint64_t now100ns)
{
    int newOwner;
    MarcoRenewResult res;
    if (!l || now100ns == UINT64_MAX) return MARCO_STATUS_DEVICE_NOT_READY;
    MarcoUmdfLeaseLock(l);
    newOwner = l->state.owner != fileOwner || !MarcoLeaseUntil(&l->state, l->state.generation, now100ns);
    res = l->cancelling ? MarcoRenewStale :
        (newOwner && l->portEpoch == UINT64_MAX) ? MarcoRenewOverflow :
        MarcoLeaseRenew(&l->state, fileOwner, fileEpoch, now100ns);
    if (res == MarcoRenewOk && newOwner) {
        MarcoPortDiscard(&l->port);
        ++l->portEpoch;
    }
    MarcoUmdfLeaseUnlock(l);
    if (res == MarcoRenewOk) return MARCO_STATUS_SUCCESS;
    if (res == MarcoRenewBusy) return MARCO_STATUS_SHARING_VIOLATION;
    if (res == MarcoRenewOverflow) return MARCO_STATUS_INTEGER_OVERFLOW;
    return MARCO_STATUS_DEVICE_NOT_READY;
}

static inline int32_t MarcoUmdfLeasePortControl(MarcoUmdfDiscoveryLease *l,
    uintptr_t fileOwner, uint64_t fileEpoch, unsigned op,
    const uint8_t *in, size_t insz, uint8_t *out, size_t outsz,
    uint64_t now100ns, size_t *used)
{
    int32_t status = MARCO_STATUS_DEVICE_NOT_READY;
    *used = 0;
    if (!l || now100ns == UINT64_MAX) return status;
    MarcoUmdfLeaseLock(l);
    if (!l->cancelling && fileEpoch == l->state.fileEpoch && l->state.owner == fileOwner &&
        MarcoLeaseUntil(&l->state, l->state.generation, now100ns) != 0u) {
        MarcoPortIo io = MarcoPortExchange(&l->port, op, in, insz, out, outsz, now100ns, used);
        switch (io) {
        case MarcoIoOk: status = MARCO_STATUS_SUCCESS; break;
        case MarcoIoStale: status = MARCO_STATUS_DEVICE_NOT_READY; break;
        case MarcoIoFull: status = MARCO_STATUS_RETRY; break;
        case MarcoIoShort: status = MARCO_STATUS_BUFFER_TOO_SMALL; break;
        default: status = MARCO_STATUS_INVALID_PARAMETER; break;
        }
    }
    MarcoUmdfLeaseUnlock(l);
    return status;
}

static inline int MarcoUmdfActivePortOwnerLocked(const MarcoUmdfDiscoveryLease *l, uint64_t gen, uint64_t now100ns)
{
    return l && !l->cancelling && MarcoLeaseUntil(&l->state, gen, now100ns) != 0u;
}

static inline int MarcoUmdfPortPeerMatchesLocked(const MarcoUmdfDiscoveryLease *l,
    uint64_t gen, const uint8_t peer[6], uint64_t now100ns)
{
    return MarcoUmdfActivePortOwnerLocked(l, gen, now100ns) &&
        l->port.token != 0u && !memcmp(l->port.peer, peer, 6);
}

static inline uint64_t MarcoUmdfPortOwnerEpoch(MarcoUmdfDiscoveryLease *l, uint64_t gen, uint64_t now100ns)
{
    uint64_t ep = 0;
    if (!l || now100ns == UINT64_MAX) return 0;
    MarcoUmdfLeaseLock(l);
    if (MarcoUmdfActivePortOwnerLocked(l, gen, now100ns)) ep = l->portEpoch;
    MarcoUmdfLeaseUnlock(l);
    return ep;
}

static inline int MarcoUmdfOpenPeerPort(MarcoUmdfDiscoveryLease *l, enum MarcoPortMode mode,
    uint64_t gen, uint64_t epoch, const uint8_t local[6], const uint8_t peer[6], uint64_t now100ns)
{
    int ok = 0;
    if (!l || now100ns == UINT64_MAX) return 0;
    MarcoUmdfLeaseLock(l);
    ok = MarcoUmdfActivePortOwnerLocked(l, gen, now100ns) && epoch == l->portEpoch &&
        MarcoPortSelectMode(&l->port, mode, local, peer);
    MarcoUmdfLeaseUnlock(l);
    return ok;
}

static inline void MarcoUmdfPortUnbind(MarcoUmdfDiscoveryLease *l)
{
    if (!l) return;
    MarcoUmdfLeaseLock(l);
    MarcoPortDiscard(&l->port);
    MarcoUmdfLeaseUnlock(l);
}

static inline MarcoPortSelection MarcoUmdfPortSelected(MarcoUmdfDiscoveryLease *l,
    uint64_t gen, const uint8_t peer[6], uint64_t now100ns)
{
    MarcoPortSelection sel = { 0 };
    if (!l || now100ns == UINT64_MAX) return sel;
    MarcoUmdfLeaseLock(l);
    if (MarcoUmdfPortPeerMatchesLocked(l, gen, peer, now100ns)) sel = l->port.selection;
    MarcoUmdfLeaseUnlock(l);
    return sel;
}

static inline int MarcoUmdfPortDeliverSelected(MarcoUmdfDiscoveryLease *l, uint64_t gen,
    const uint8_t peer[6], uint64_t selection, const uint8_t *ip, size_t bytes, uint64_t now100ns)
{
    int ok = 0;
    if (!l || !selection || now100ns == UINT64_MAX) return 0;
    MarcoUmdfLeaseLock(l);
    if (MarcoUmdfPortPeerMatchesLocked(l, gen, peer, now100ns) && l->port.selection.id == selection)
        ok = MarcoPortPush(&l->port, 1, ip, bytes, now100ns) == MarcoPortOkay;
    MarcoUmdfLeaseUnlock(l);
    return ok;
}

static inline int MarcoUmdfPortProveSelected(MarcoUmdfDiscoveryLease *l, uint64_t gen,
    const uint8_t peer[6], uint64_t selection, uint64_t now100ns)
{
    int ok = 0;
    if (!l || !selection || now100ns == UINT64_MAX) return 0;
    MarcoUmdfLeaseLock(l);
    if (MarcoUmdfPortPeerMatchesLocked(l, gen, peer, now100ns) && l->port.selection.id == selection) {
        l->port.mode = MarcoPortProven;
        ok = 1;
    }
    MarcoUmdfLeaseUnlock(l);
    return ok;
}

static inline int MarcoUmdfPortReceive(MarcoUmdfDiscoveryLease *l, uint64_t gen,
    const uint8_t peer[6], const uint8_t *ip, size_t bytes, uint64_t now100ns)
{
    int ok = 0;
    if (!l || now100ns == UINT64_MAX) return 0;
    MarcoUmdfLeaseLock(l);
    if (MarcoUmdfPortPeerMatchesLocked(l, gen, peer, now100ns))
        ok = MarcoPortPush(&l->port, 1, ip, bytes, now100ns) == MarcoPortOkay;
    MarcoUmdfLeaseUnlock(l);
    return ok;
}

static inline size_t MarcoUmdfPortPeekWindow(MarcoUmdfDiscoveryLease *l, uint64_t gen,
    const uint8_t peer[6], int allowUnicast, int allowGroup, uint8_t *ip, size_t capacity,
    uint64_t *ticket, uint64_t now100ns)
{
    size_t bytes = 0;
    *ticket = 0;
    if (!l || now100ns == UINT64_MAX) return 0;
    MarcoUmdfLeaseLock(l);
    if (MarcoUmdfPortPeerMatchesLocked(l, gen, peer, now100ns)) {
        MarcoPortPacket *head = MarcoPortPeekWindow(&l->port, allowUnicast, allowGroup, now100ns);
        if (head && head->size <= capacity) {
            bytes = head->size;
            memcpy(ip, head->ip, bytes);
            *ticket = head->ticket;
        }
    }
    MarcoUmdfLeaseUnlock(l);
    return bytes;
}

static inline size_t MarcoUmdfPortPeek(MarcoUmdfDiscoveryLease *l, uint64_t gen,
    const uint8_t peer[6], uint8_t *ip, size_t capacity, uint64_t *ticket, uint64_t now100ns)
{
    return MarcoUmdfPortPeekWindow(l, gen, peer, 1, 1, ip, capacity, ticket, now100ns);
}

static inline void MarcoUmdfPortConsume(MarcoUmdfDiscoveryLease *l, uint64_t ticket)
{
    if (!l || !ticket) return;
    MarcoUmdfLeaseLock(l);
    MarcoPortRemoveTicket(&l->port.tx, ticket);
    MarcoUmdfLeaseUnlock(l);
}

static inline int MarcoUmdfPortQueueOutbound(MarcoUmdfDiscoveryLease *l, uint64_t gen,
    const uint8_t peer[6], const uint8_t *ip, size_t bytes, uint64_t now100ns)
{
    int ok = 0;
    if (!l || !ip || now100ns == UINT64_MAX) return 0;
    MarcoUmdfLeaseLock(l);
    if (MarcoUmdfPortPeerMatchesLocked(l, gen, peer, now100ns))
        ok = MarcoPortPush(&l->port, 0, ip, bytes, now100ns) == MarcoPortOkay;
    MarcoUmdfLeaseUnlock(l);
    return ok;
}

/* Submit one host command to queue 0 using 52-bit AWE payload buffer addresses. */
static inline int32_t MarcoUmdfSubmitCommand(void *io, const MarcoUmdfBootIoOps *ops,
    MarcoUmdfRadioEngine *r, const uint8_t *wire, size_t bytes, int runtime)
{
    uint32_t rev, gp;
    if (!ops->present(io)) return MARCO_STATUS_DEVICE_NOT_CONNECTED;
    rev = ops->read32(io, MarcoUmdfCsrHwRev);
    if (MarcoUmdfCsrBad(rev) || rev != 0x430u) return MARCO_STATUS_DEVICE_NOT_CONNECTED;
    gp = ops->read32(io, MarcoUmdfCsrGpControl);
    if (MarcoUmdfCsrBad(gp) || !(gp & 0x08000000u)) return MARCO_STATUS_DEVICE_POWERED_OFF;
    if (!MarcoQ0Stage64(&r->q0, wire, bytes,
            r->stage.controls[MarcoAweControlCommand].cpu,
            r->stage.q0Payloads.cpu,
            r->stage.q0Payloads.physical))
        return MARCO_STATUS_INVALID_DEVICE_STATE;
    if (runtime) {
        r->q0.runtimeGroup = wire[1];
        r->q0.runtimeOpcode = wire[0];
        r->q0.runtimePending = 1;
    }
    ++r->q0.published;
    ops->memoryBarrier(io);
    if (!ops->write32(io, MarcoUmdfCsrTxDoorbell, (uint16_t)r->q0.published))
        return MARCO_STATUS_DEVICE_NOT_CONNECTED;
    return MARCO_STATUS_SUCCESS;
}

static inline int MarcoUmdfNextRuntimeSeq(const MarcoUmdfRadioEngine *r, uint8_t *seq)
{
    if (!seq || !r || r->q0.published < MarcoInitCommandCount ||
        r->q0.published != r->q0.retired || r->q0.published == UINT64_MAX) return 0;
    *seq = (uint8_t)r->q0.published;
    return 1;
}

static inline int32_t MarcoUmdfSendRuntimeCmd(void *io, const MarcoUmdfBootIoOps *ops,
    MarcoUmdfRadioEngine *r, const uint8_t *wire, size_t bytes)
{
    uint8_t seq;
    if (!MarcoUmdfNextRuntimeSeq(r, &seq) || !MarcoQ0RuntimeShape(wire, bytes) || wire[2] != seq)
        return MARCO_STATUS_INVALID_DEVICE_STATE;
    return MarcoUmdfSubmitCommand(io, ops, r, wire, bytes, 1);
}

static inline int32_t MarcoUmdfDrainInitAndRepost(void *io, const MarcoUmdfBootIoOps *ops,
    MarcoUmdfRadioEngine *r, MarcoInitState *state)
{
    int32_t status = MarcoUmdfAweDrainInit(&r->stage, state);
    if (status != 0) return status;
    if (r->stage.rxState.producer != r->stage.postedRx) {
        status = MarcoUmdfPostRx(io, ops, r->stage.rxState.producer);
        if (status == 0) r->stage.postedRx = r->stage.rxState.producer;
    }
    return status;
}

static inline int32_t MarcoUmdfRunOptionalPnvm(void *io, const MarcoUmdfBootIoOps *ops,
    MarcoUmdfRadioEngine *r, MarcoInitState *state, const MarcoAx101FirmwareLayout *layout,
    const MarcoUmdfPlatformSnapshot *plat)
{
    uint64_t startUs;
    int32_t status;
    if (!r->alive.needsPnvm) return MARCO_STATUS_SUCCESS;
    if (r->cancelRequested) return MARCO_STATUS_CANCELLED;
    if (layout->pnvmNotificationVersion != 1u) return MARCO_STATUS_REVISION_MISMATCH;
    if (plat) {
        if (r->alive.hasOemSku && plat->emptyPnvmOemStatus != 0) return plat->emptyPnvmOemStatus;
        if (plat->emptyPnvmBaseStatus != 0) return plat->emptyPnvmBaseStatus;
        if (MarcoUefiHasMatchingReducedPowerSku(plat, r->stage.aliveSku))
            return MARCO_STATUS_NOT_SUPPORTED;
    }

    status = MarcoUmdfDrainInitAndRepost(io, ops, r, state);
    if (status != 0) return status;
    if (r->cancelRequested) return MARCO_STATUS_CANCELLED;
    state->pnvmAwaiting = 1;
    status = MarcoUmdfNotifyEmptyPnvm(io, ops);
    if (status != 0) return status;

    startUs = ops->nowUs(io);
    if (startUs == UINT64_MAX) return MARCO_STATUS_UNSUCCESSFUL;
    for (;;) {
        uint64_t nowUs = ops->nowUs(io);
        uint32_t waitUs, events;
        if (r->cancelRequested) return MARCO_STATUS_CANCELLED;
        if (nowUs == UINT64_MAX || nowUs < startUs) return MARCO_STATUS_UNSUCCESSFUL;
        if (nowUs - startUs >= 250000u) return MARCO_STATUS_IO_TIMEOUT;
        waitUs = (uint32_t)(250000u - (nowUs - startUs));
        if (waitUs > 15000u) waitUs = 15000u;
        events = ops->waitIrqs(io, waitUs);
        if (events & MarcoIrqError) return MARCO_STATUS_DEVICE_HARDWARE_ERROR;
        if (events & MarcoIrqRfKill) return MARCO_STATUS_DEVICE_POWERED_OFF;
        if (events & MarcoIrqRx) {
            status = MarcoUmdfDrainInitAndRepost(io, ops, r, state);
            if (status != 0) return status;
            if (state->pnvmReceived) {
                ops->rearmIrqs(io);
                return state->pnvmStatus ? MARCO_STATUS_DEVICE_HARDWARE_ERROR : MARCO_STATUS_SUCCESS;
            }
        }
        ops->rearmIrqs(io);
    }
}

static inline int32_t MarcoUmdfRunInitExchange(void *io, const MarcoUmdfBootIoOps *ops,
    MarcoUmdfRadioEngine *r, MarcoInitState *state, unsigned completions)
{
    uint64_t startUs = ops->nowUs(io);
    const uint64_t timeoutUs = 4000000u;
    if (startUs == UINT64_MAX) return MARCO_STATUS_UNSUCCESSFUL;
    for (;;) {
        uint64_t nowUs;
        uint32_t waitUs, events;
        int32_t status;
        if (r->cancelRequested) return MARCO_STATUS_CANCELLED;
        nowUs = ops->nowUs(io);
        if (nowUs == UINT64_MAX || nowUs < startUs) return MARCO_STATUS_UNSUCCESSFUL;
        if (nowUs - startUs >= timeoutUs) return MARCO_STATUS_IO_TIMEOUT;

        status = MarcoUmdfDrainInitAndRepost(io, ops, r, state);
        if (status != 0) return status;
        if (!MarcoQ0Confirm(&r->q0, state->submitted, state->acknowledged))
            return MARCO_STATUS_DEVICE_PROTOCOL_ERROR;
        if (state->acknowledged == completions) return MARCO_STATUS_SUCCESS;

        if (state->submitted == state->acknowledged &&
            (state->submitted < MarcoInitGetNvm || state->initComplete)) {
            uint8_t wire[MarcoInitWireCapacity];
            size_t bytes;
            if (r->cancelRequested) return MARCO_STATUS_CANCELLED;
            if (state->submitted != r->q0.published || !MarcoInitBuild(state, wire))
                return MARCO_STATUS_INVALID_DEVICE_STATE;
            bytes = 8u + wire[4];
            if (bytes > sizeof(wire)) return MARCO_STATUS_INVALID_DEVICE_STATE;
            status = MarcoUmdfSubmitCommand(io, ops, r, wire, bytes, 0);
            if (status != 0) return status;
            ++state->submitted;
        }
        waitUs = (uint32_t)(timeoutUs - (nowUs - startUs));
        if (waitUs > 15000u) waitUs = 15000u;
        events = ops->waitIrqs(io, waitUs);
        if (events & MarcoIrqError) return MARCO_STATUS_DEVICE_HARDWARE_ERROR;
        if (events & MarcoIrqRfKill) return MARCO_STATUS_DEVICE_POWERED_OFF;
        ops->rearmIrqs(io);
    }
}

/* Optional trusted BIOS/ACPI WRDD follow-up if cold boot GET_CURRENT returned '00' (World).
 * Matches Linux v6.12 mvm/nvm.c iwl_mvm_init_mcc -> MCC_SOURCE_BIOS (2). */
typedef struct {
    uint16_t requestedMcc;
    uint8_t seq;
    uint8_t done;
    uint8_t stale;
    uint8_t rejected;
    MarcoCurrentRegulatory reg;
    MarcoBoardChannels channels;
} MarcoUmdfBiosMccCtx;

static inline int32_t MarcoUmdfBiosMccConsume(void *context, MarcoRuntimeEvent kind,
    const uint8_t *p, size_t size)
{
    MarcoUmdfBiosMccCtx *ctx = (MarcoUmdfBiosMccCtx *)context;
    if (MarcoPowerCtKill(p, size)) return MARCO_STATUS_DEVICE_POWERED_OFF;
    if (kind == MarcoRtRegChange) {
        if (size < 12u || MarcoAx101AliveLe16(p + 10u) != ctx->requestedMcc) ctx->stale = 1;
        return MARCO_STATUS_SUCCESS;
    }
    if (kind == MarcoRtCommandReply && p[6] == ctx->seq && !p[7] && p[4] == 0xc8u && p[5] <= 1u) {
        if (size >= 28u) {
            const uint8_t *body = p + 8u;
            ctx->reg.fwStatus = MarcoAx101AliveLe32(body);
            ctx->reg.country = MarcoAx101AliveLe16(body + 4u);
            ctx->reg.capabilities = MarcoAx101AliveLe16(body + 6u);
            ctx->reg.geo = MarcoAx101AliveLe16(body + 10u);
            ctx->reg.source = body[12u];
            ctx->reg.channelCount = MarcoAx101AliveLe32(body + 16u);
        }
        if (size < 8u || !MarcoReadCurrentMcc(p + 8u, size - 8u, &ctx->reg)) {
            ctx->rejected = 1;
            ctx->done = 1;
            return MARCO_STATUS_SUCCESS;
        }
        MarcoReadBoardChannelFlags(p + 28u, ctx->reg.channelCount, &ctx->channels);
        ctx->done = 1;
    }
    return MARCO_STATUS_SUCCESS;
}

static inline int32_t MarcoUmdfTryApplyBiosMcc(void *io, const MarcoUmdfBootIoOps *ops,
    MarcoUmdfRadioEngine *r, MarcoInitState *init, uint16_t biosMcc, uint8_t fwMccSource)
{
    uint8_t wire[MarcoInitWireCapacity];
    MarcoUmdfBiosMccCtx ctx;
    uint64_t startUs;
    int32_t status;
    if (!MarcoRegIsTrustedBiosWrddMcc(biosMcc)) return MARCO_STATUS_SUCCESS;
    memset(wire, 0, sizeof(wire));
    memset(&ctx, 0, sizeof(ctx));
    ctx.requestedMcc = biosMcc;
    ctx.seq = (uint8_t)r->q0.published;
    wire[0] = 0xc8u;
    wire[1] = 1u;
    wire[2] = ctx.seq;
    wire[4] = 28u;
    wire[8] = (uint8_t)(biosMcc & 0xffu);
    wire[9] = (uint8_t)((biosMcc >> 8) & 0xffu);
    wire[10] = fwMccSource ? fwMccSource : 2u; /* MCC_SOURCE_BIOS (2) */

    status = MarcoUmdfSubmitCommand(io, ops, r, wire, 8u + 28u, 1);
    if (status != 0) return status;

    startUs = ops->nowUs(io);
    if (startUs == UINT64_MAX) return MARCO_STATUS_UNSUCCESSFUL;
    for (;;) {
        uint64_t nowUs = ops->nowUs(io);
        uint32_t events;
        if (r->cancelRequested) return MARCO_STATUS_CANCELLED;
        if (nowUs == UINT64_MAX || nowUs < startUs || nowUs - startUs >= 1500000u)
            return MARCO_STATUS_IO_TIMEOUT;
        events = ops->waitIrqs(io, 15000u);
        if (events & MarcoIrqError) return MARCO_STATUS_DEVICE_HARDWARE_ERROR;
        if (events & MarcoIrqRfKill) return MARCO_STATUS_DEVICE_POWERED_OFF;
        if (events & MarcoIrqRx) {
            status = MarcoUmdfAweDrainRuntime(&r->stage, MarcoUmdfBiosMccConsume, &ctx);
            if (status != 0) return status;
            if (r->stage.rxState.producer != r->stage.postedRx) {
                status = MarcoUmdfPostRx(io, ops, r->stage.rxState.producer);
                if (status != 0) return status;
                r->stage.postedRx = r->stage.rxState.producer;
            }
            if (ctx.done) {
                if (!MarcoQ0RuntimeAck(&r->q0, 1u, 0xc8u, ctx.seq))
                    return MARCO_STATUS_DEVICE_PROTOCOL_ERROR;
                ops->rearmIrqs(io);
                if (ctx.rejected) {
                    r->init.currentMcc = ctx.reg;
                    return MARCO_STATUS_DEVICE_PROTOCOL_ERROR;
                }
                if (!ctx.stale) {
                    init->regulatory = ctx.reg;
                    init->regionChannels = ctx.channels;
                    r->init.biosMccApplied = biosMcc;
                }
                return MARCO_STATUS_SUCCESS;
            }
        }
        ops->rearmIrqs(io);
    }
}

static inline int32_t MarcoUmdfTryApplyAutoLarMcc(void *io, const MarcoUmdfBootIoOps *ops,
    MarcoUmdfRadioEngine *r, MarcoInitState *init, uint16_t targetMcc)
{
    static const uint8_t sources[] = { MarcoMccSourceWifi, MarcoMccSourceBios, MarcoMccSourceMccApi };
    size_t si;
    if (!MarcoRegIsOfficiallyAssignedAlpha2(targetMcc)) return MARCO_STATUS_SUCCESS;
    for (si = 0u; si < sizeof(sources) / sizeof(sources[0]); ++si) {
        uint8_t wire[MarcoInitWireCapacity];
        MarcoUmdfBiosMccCtx ctx;
        uint64_t startUs;
        int32_t status;
        memset(wire, 0, sizeof(wire));
        memset(&ctx, 0, sizeof(ctx));
        ctx.requestedMcc = targetMcc;
        ctx.seq = (uint8_t)r->q0.published;
        wire[0] = 0xc8u;
        wire[1] = 1u;
        wire[2] = ctx.seq;
        wire[4] = 28u;
        wire[8] = (uint8_t)(targetMcc & 0xffu);
        wire[9] = (uint8_t)((targetMcc >> 8) & 0xffu);
        wire[10] = sources[si];

        status = MarcoUmdfSubmitCommand(io, ops, r, wire, 8u + 28u, 1);
        if (status != 0) return status;

        startUs = ops->nowUs(io);
        if (startUs == UINT64_MAX) return MARCO_STATUS_UNSUCCESSFUL;
        for (;;) {
            uint64_t nowUs = ops->nowUs(io);
            uint32_t events;
            if (r->cancelRequested) return MARCO_STATUS_CANCELLED;
            if (nowUs == UINT64_MAX || nowUs < startUs || nowUs - startUs >= 1500000u)
                return MARCO_STATUS_IO_TIMEOUT;
            events = ops->waitIrqs(io, 15000u);
            if (events & MarcoIrqError) return MARCO_STATUS_DEVICE_HARDWARE_ERROR;
            if (events & MarcoIrqRfKill) return MARCO_STATUS_DEVICE_POWERED_OFF;
            if (events & MarcoIrqRx) {
                status = MarcoUmdfAweDrainRuntime(&r->stage, MarcoUmdfBiosMccConsume, &ctx);
                if (status != 0) return status;
                if (r->stage.rxState.producer != r->stage.postedRx) {
                    status = MarcoUmdfPostRx(io, ops, r->stage.rxState.producer);
                    if (status != 0) return status;
                    r->stage.postedRx = r->stage.rxState.producer;
                }
                if (ctx.done) {
                    if (!MarcoQ0RuntimeAck(&r->q0, 1u, 0xc8u, ctx.seq))
                        return MARCO_STATUS_DEVICE_PROTOCOL_ERROR;
                    ops->rearmIrqs(io);
                    if (!ctx.rejected && !ctx.stale &&
                        MarcoRegIsOfficiallyAssignedAlpha2(ctx.reg.country)) {
                        init->regulatory = ctx.reg;
                        init->regionChannels = ctx.channels;
                        r->init.biosMccApplied = (uint16_t)ctx.reg.country;
                        return MARCO_STATUS_SUCCESS;
                    }
                    break;
                }
            }
            ops->rearmIrqs(io);
        }
    }
    return MARCO_STATUS_SUCCESS;
}

static inline void MarcoUmdfRefreshAirDiagSummary(MarcoUmdfRadioEngine *r)
{
    unsigned i, count = 0u, outIdx = 0u;
    r->airDiag.magic = (uint32_t)MarcoUmdfAirDiagMagic;
    r->airDiag.version = (uint32_t)MarcoUmdfAirDiagVersion;
    r->airDiag.txPolicy = r->txPolicy;
    r->airDiag.multiPeerMode = r->multiPeerMode;
    r->airDiag.currentChannel = r->mac.channel ? r->mac.channel : r->phy.confirmed;
    r->airDiag.currentClass = r->mac.operatingClass ? r->mac.operatingClass : r->phy.operatingClass;
    r->airDiag.appliedCountryRaw = r->appliedCountryRaw;
    for (i = 0u; i < MarcoUmdfMaxPeers; ++i) {
        if (r->peers[i].active && r->peers[i].state.generation != 0u)
            ++count;
    }
    if (count == 0u && r->multiPeerMode && r->airDiag.peerCount > 0u) {
        /* Preserve the last active peer snapshot across user-mode lease close / StopRadio
         * so IOCTL_MARCODROP_AX101_READ_DIAG_LOG always retains session peer evidence. */
        return;
    }
    memset(r->airDiag.peers, 0, sizeof(r->airDiag.peers));
    for (i = 0u; i < MarcoUmdfMaxPeers && outIdx < MarcoUmdfMaxPeers; ++i) {
        MarcoUmdfDiagPeerEntry *dst;
        const MarcoUmdfPeerTableEntry *src = &r->peers[i];
        if (!src->active || src->state.generation == 0u) continue;
        dst = &r->airDiag.peers[outIdx++];
        dst->active = 1u;
        memcpy(dst->mac, src->mac, 6u);
        dst->lastChannel = src->state.channel;
        dst->lastClass = src->state.operatingClass;
        dst->directMaster = src->state.schedule.directMaster;
        dst->peerHeight = src->state.schedule.peerHeight;
        dst->countryRaw = src->countryRaw;
        dst->socialBitmap = src->socialBitmap;
        dst->sui = src->sui;
        dst->awCounter = src->state.schedule.awCounter;
        dst->serviceBitmask = src->serviceBitmask;
        dst->masterMetric = src->state.schedule.masterMetric;
        dst->rxActions = src->rxActions;
        dst->rxIpv6 = src->rxIpv6;
        dst->txUnicastAcked = src->txUnicastAcked;
        dst->txUnicastFailed = src->txUnicastFailed;
        dst->rxTcpSegments = src->rxTcpSegments;
        dst->lastSeen100ns = src->state.seen100ns;
        memcpy(dst->topMaster, src->state.schedule.topMaster, 6u);
        memcpy(dst->slotChannels, src->state.schedule.channels, 16u);
        memcpy(dst->slotClasses, src->state.schedule.classes, 16u);
    }
    r->airDiag.peerCount = (uint16_t)outIdx;
}

static inline void MarcoUmdfRecordDiagActionPacket(MarcoUmdfRadioEngine *r, uint64_t now100ns,
    const MarcoAwdlRxEvent *frame, uint16_t accepted)
{
    MarcoUmdfDiagPacketEntry *ent;
    uint32_t slot;
    size_t copyBytes;
    if (!r || !frame || !frame->body || frame->length < 8u) return;
    slot = r->airDiag.packetWriteIndex % MarcoUmdfDiagPacketSlots;
    r->airDiag.packetWriteIndex = (slot + 1u) % MarcoUmdfDiagPacketSlots;
    MarcoUmdfSatInc(&r->airDiag.totalDiagPackets);
    ent = &r->airDiag.packets[slot];
    memset(ent, 0, sizeof(*ent));
    ent->timestamp100ns = now100ns;
    ent->direction = 0u;
    ent->channel = frame->channel;
    ent->operatingClass = r->mac.operatingClass ? r->mac.operatingClass : r->phy.operatingClass;
    ent->kind = 1u;
    ent->length = (uint16_t)(frame->length > 0xffffu ? 0xffffu : frame->length);
    ent->detail = frame->body[6];
    ent->aux = accepted;
    memcpy(ent->peerMac, frame->source, 6u);
    copyBytes = frame->length > sizeof(ent->head) ? sizeof(ent->head) : frame->length;
    memcpy(ent->head, frame->body, copyBytes);
}

static inline void MarcoUmdfRecordDiagIpPacket(MarcoUmdfRadioEngine *r, uint64_t now100ns,
    uint8_t direction, const uint8_t peerMac[6], const uint8_t *ip, size_t bytes, uint16_t retries)
{
    MarcoUmdfDiagPacketEntry *ent;
    uint32_t slot;
    size_t copyBytes;
    if (!r || !ip || bytes < 40u) return;
    slot = r->airDiag.packetWriteIndex % MarcoUmdfDiagPacketSlots;
    r->airDiag.packetWriteIndex = (slot + 1u) % MarcoUmdfDiagPacketSlots;
    MarcoUmdfSatInc(&r->airDiag.totalDiagPackets);
    ent = &r->airDiag.packets[slot];
    memset(ent, 0, sizeof(*ent));
    ent->timestamp100ns = now100ns;
    ent->direction = direction;
    ent->channel = r->mac.channel ? r->mac.channel : r->phy.confirmed;
    ent->operatingClass = r->mac.operatingClass ? r->mac.operatingClass : r->phy.operatingClass;
    ent->length = (uint16_t)(bytes > 0xffffu ? 0xffffu : bytes);
    if (peerMac) memcpy(ent->peerMac, peerMac, 6u);
    if (ip[6] == 58u && bytes >= 44u) {
        ent->kind = 2u;
        ent->detail = ip[40];
        ent->aux = retries;
    } else if (ip[6] == 17u && bytes >= 48u) {
        ent->kind = 3u;
        ent->detail = (uint16_t)MarcoPortBe16(ip + 42u);
        if (bytes >= 60u) {
            uint8_t qd = ip[53];
            uint8_t an = ip[55];
            ent->aux = (uint16_t)(((uint16_t)an << 8) | qd);
        } else {
            ent->aux = retries;
        }
    } else if (ip[6] == 6u && bytes >= 60u) {
        ent->kind = 4u;
        ent->detail = (uint16_t)MarcoPortBe16(ip + 42u);
        ent->aux = (uint16_t)(((uint16_t)retries << 8) | ip[53]);
    } else {
        ent->kind = 5u;
        ent->detail = ip[6];
        ent->aux = retries;
    }
    copyBytes = bytes - 40u;
    if (copyBytes > sizeof(ent->head)) copyBytes = sizeof(ent->head);
    if (copyBytes) memcpy(ent->head, ip + 40u, copyBytes);
}

static inline MarcoUmdfPeerTableEntry *MarcoUmdfFindPeerEntry(MarcoUmdfRadioEngine *r,
    const uint8_t mac[6])
{
    unsigned i;
    if (!r || !mac) return NULL;
    for (i = 0u; i < MarcoUmdfMaxPeers; ++i) {
        if (r->peers[i].active && memcmp(r->peers[i].mac, mac, 6u) == 0)
            return &r->peers[i];
    }
    return NULL;
}

static inline void MarcoUmdfStagePendingIpDiag(MarcoUmdfDiscoveryRadioTx *tx,
    const uint8_t destMac[6], const uint8_t *ip, size_t bytes)
{
    size_t copyBytes;
    if (!tx) return;
    if (destMac) memcpy(tx->pendingDestMac, destMac, 6u);
    else memset(tx->pendingDestMac, 0, 6u);
    copyBytes = bytes > sizeof(tx->pendingIpHead) ? sizeof(tx->pendingIpHead) : bytes;
    tx->pendingIpBytes = (uint16_t)copyBytes;
    if (copyBytes && ip) memcpy(tx->pendingIpHead, ip, copyBytes);
}

static inline void MarcoUmdfRecordDiagDroppedUnicastMpdu(MarcoUmdfRadioEngine *r,
    uint64_t now100ns, const uint8_t *packet, size_t bytes)
{
    const uint8_t *desc, *mac, *payload;
    MarcoUmdfPeerTableEntry *pe;
    MarcoUmdfDiagPacketEntry *ent;
    uint32_t word, status, slot;
    size_t packetLength, mpdu, copyBytes;
    uint16_t fc;
    if (!r || !packet || bytes < 72u + 24u || bytes > MarcoRxBufferBytes) return;
    word = MarcoAx101AliveLe32(packet);
    packetLength = word & 0x3fffu;
    if ((word & 0x003f0000u) || packetLength > bytes - 4u || packetLength < 68u + 24u ||
        packet[4] != 0xc1u || packet[5] != 0u || !(packet[7] & 0x80u)) return;
    desc = packet + 8u;
    mpdu = MarcoAx101AliveLe16(desc);
    status = MarcoAx101AliveLe32(desc + 12u);
    if (mpdu < 24u || mpdu > packetLength - 68u || desc[42] != r->phy.confirmed ||
        (status & 3u) != 3u || (status & (0x700u | (1u << 22)))) return;
    mac = desc + 64u;
    if (memcmp(mac + 4u, r->filter.local, 6u) != 0 ||
        !MarcoPeerUnicastMac(mac + 10u) || memcmp(mac + 10u, r->filter.local, 6u) == 0)
        return;
    pe = MarcoUmdfFindPeerEntry(r, mac + 10u);
    if (pe) {
        if (pe->dropDiagCount >= 8u) return;
        ++pe->dropDiagCount;
    }
    fc = (uint16_t)MarcoAx101AliveLe16(mac);
    slot = r->airDiag.packetWriteIndex % MarcoUmdfDiagPacketSlots;
    r->airDiag.packetWriteIndex = (slot + 1u) % MarcoUmdfDiagPacketSlots;
    MarcoUmdfSatInc(&r->airDiag.totalDiagPackets);
    ent = &r->airDiag.packets[slot];
    memset(ent, 0, sizeof(*ent));
    ent->timestamp100ns = now100ns;
    ent->direction = 0u;
    ent->channel = desc[42];
    ent->operatingClass = r->mac.operatingClass ? r->mac.operatingClass : r->phy.operatingClass;
    ent->kind = 6u;
    ent->length = (uint16_t)(mpdu > 0xffffu ? 0xffffu : mpdu);
    ent->detail = fc;
    ent->aux = (uint16_t)MarcoAx101AliveLe16(desc + 2u);
    memcpy(ent->peerMac, mac + 10u, 6u);
    payload = mac + 24u;
    copyBytes = mpdu - 24u;
    if (copyBytes > sizeof(ent->head)) copyBytes = sizeof(ent->head);
    if (copyBytes) memcpy(ent->head, payload, copyBytes);
}

static inline MarcoUmdfPeerTableEntry *MarcoUmdfFindOrCreatePeerEntry(MarcoUmdfRadioEngine *r,
    const uint8_t mac[6])
{
    MarcoUmdfPeerTableEntry *slot;
    uint64_t oldestKey = UINT64_MAX;
    unsigned i, oldestIdx = 0u;
    if (!r || !mac || !MarcoPeerUnicastMac(mac)) return NULL;
    slot = MarcoUmdfFindPeerEntry(r, mac);
    if (slot) return slot;
    for (i = 0u; i < MarcoUmdfMaxPeers; ++i) {
        uint64_t key;
        if (!r->peers[i].active) {
            slot = &r->peers[i];
            break;
        }
        key = r->peers[i].state.seen100ns ? r->peers[i].state.seen100ns : r->peers[i].state.lastActive100ns;
        if (key < oldestKey) {
            oldestKey = key;
            oldestIdx = i;
        }
    }
    if (!slot) {
        slot = &r->peers[oldestIdx];
    }
    memset(slot, 0, sizeof(*slot));
    slot->active = 1u;
    memcpy(slot->mac, mac, 6u);
    return slot;
}

static inline void MarcoUmdfDecodeChanPair(uint8_t enc, uint8_t b0, uint8_t b1,
    uint8_t *outCh, uint8_t *outCl)
{
    *outCh = 0u;
    *outCl = 0u;
    if (enc == 0u) {
        if (b0 != 0u && b0 != 0xffu) {
            *outCh = b0;
            *outCl = b0 <= 14u ? 81u : 128u;
        }
    } else if (enc == 1u) {
        if (!(b0 == 0xffu && b1 == 0xffu) && b1 != 0u && b1 != 0xffu) {
            *outCh = b1;
            *outCl = b1 <= 14u ? 81u : 128u;
        }
    } else if (enc == 3u) {
        if (!(b0 == 0xffu && b1 == 0xffu) && b0 != 0u && b0 != 0xffu) {
            *outCh = b0;
            *outCl = (b0 == 6u && b1 >= 81u && b1 <= 84u)
                ? 81u
                : (b1 ? b1 : (b0 <= 14u ? 81u : 128u));
        }
    }
}

static inline void MarcoUmdfDecodePeerChanSeq(const uint8_t *v, size_t n,
    uint8_t defaultCh, uint8_t defaultOp, MarcoHeardSchedule *s)
{
    unsigned count, width, i;
    uint8_t enc, fillCh = 0u, fillCl = 0u, prevCh = defaultCh, prevCl = defaultOp;
    uint16_t rawFill;
    if (!v || n < 6u || !s) return;
    enc = v[1];
    if (enc != 0u && enc != 1u && enc != 3u) return;
    width = enc == 0u ? 1u : 2u;
    count = (unsigned)v[0] + 1u;
    if (count > 16u) count = 16u;
    rawFill = MarcoAx101AliveLe16(v + 4u);
    if (rawFill != 0xffffu && rawFill != 0u) {
        if (enc == 0u) MarcoUmdfDecodeChanPair(0u, v[4], 0u, &fillCh, &fillCl);
        else MarcoUmdfDecodeChanPair(enc, v[4], v[5], &fillCh, &fillCl);
    }
    for (i = 0u; i < 16u; ++i) {
        uint8_t ch = 0u, cl = 0u;
        unsigned idx = i < count ? i : (i % count);
        if (6u + (idx + 1u) * width <= n) {
            if (enc == 0u) MarcoUmdfDecodeChanPair(0u, v[6u + idx], 0u, &ch, &cl);
            else MarcoUmdfDecodeChanPair(enc, v[6u + 2u * idx], v[7u + 2u * idx], &ch, &cl);
        }
        if (!ch) {
            if (rawFill == 0xffffu) {
                ch = prevCh;
                cl = prevCl;
            } else if (fillCh) {
                ch = fillCh;
                cl = fillCl;
            } else {
                ch = defaultCh;
                cl = defaultOp;
            }
        } else {
            prevCh = ch;
            prevCl = cl;
        }
        s->channels[i] = ch;
        s->classes[i] = cl;
    }
}

static inline int MarcoUmdfParseMultiPeerAction(const MarcoAwdlRxEvent *f,
    const MarcoAwdlPhyPolicy *policy, MarcoHeardSchedule *s,
    uint16_t *outCountryRaw, uint16_t *outSocialBits, uint16_t *outSui, uint32_t *outBitmask)
{
    const uint8_t *p, *sync = NULL, *table = NULL, *electV1 = NULL, *election = NULL;
    const uint8_t *svc = NULL, *path = NULL;
    size_t left, syncSize = 0u, tableSize = 0u, pathSize = 0u, electionSize = 0u;
    unsigned slot = 0u, leftUs = 0u, i;
    uint8_t defaultOp;
    uint16_t aw = 0u;
    memset(s, 0, sizeof(*s));
    *outCountryRaw = 0u;
    *outSocialBits = 0u;
    *outSui = 0u;
    *outBitmask = 0u;
    if (!f || f->kind != MarcoAwdlRxAction || f->length < 16u || f->length > 2304u || !f->channel)
        return 0;
    p = f->body + 16u;
    left = f->length - 16u;
    while (left >= 3u) {
        unsigned tag = p[0], n = MarcoAx101AliveLe16(p + 1u);
        p += 3u;
        left -= 3u;
        if (n > left) break;
        if (tag == 4u) {
            if (!sync && n >= 33u) { sync = p; syncSize = n; }
        } else if (tag == 5u) {
            if (!electV1 && n >= 21u) electV1 = p;
        } else if (tag == 6u && n >= 9u) {
            svc = p;
        } else if (tag == 12u && n >= 4u) {
            path = p; pathSize = n;
        } else if (tag == 18u) {
            if (!table && n >= 6u) { table = p; tableSize = n; }
        } else if (tag == 24u) {
            if (!election && n >= 24u) { election = p; electionSize = n; }
        }
        p += n;
        left -= n;
    }
    if (!sync) return 0;
    defaultOp = (f->channel >= 36u && (!policy || MarcoAwdlPhyPermittedClass(policy, f->channel, 128u)))
        ? 128u : MarcoAwdlPhy20Class(f->channel);
    if (!defaultOp) defaultOp = f->channel <= 14u ? 81u : 128u;
    for (i = 0u; i < 16u; ++i) {
        s->channels[i] = f->channel;
        s->classes[i] = defaultOp;
    }
    if (syncSize >= 39u)
        MarcoUmdfDecodePeerChanSeq(sync + 33u, syncSize - 33u, f->channel, defaultOp, s);
    if (table)
        MarcoUmdfDecodePeerChanSeq(table, tableSize, f->channel, defaultOp, s);
    s->awCounter = MarcoAx101AliveLe16(sync + 29u);
    s->downTu = MarcoAx101AliveLe16(sync + 1u);
    if (s->downTu == 0u) s->downTu = 1u;
    else if (s->downTu > 64u) s->downTu = 64u;
    if (MarcoHeardPosition(s, 0u, &slot, &leftUs, &aw)) {
        /* An iPhone with master_channel=6 dynamically visits Ch 149 on social/data slots;
         * record the actual observed channel on the current slot instead of dropping the MIF. */
        s->channels[slot] = f->channel;
        s->classes[slot] = defaultOp;
    }
    if (policy) {
        for (i = 0u; i < 16u; ++i) {
            uint8_t c = s->channels[i];
            if (c >= 36u && MarcoAwdlPhyPermitted(policy, c)) {
                s->classes[i] = MarcoAwdlPhyPermittedClass(policy, c, 128u)
                    ? 128u : MarcoAwdlPhy20Class(c);
            }
        }
    }
    if (svc) {
        *outSui = MarcoAx101AliveLe16(svc + 3u);
        *outBitmask = MarcoAx101AliveLe32(svc + 5u);
    }
    if (path) {
        if (pathSize >= 13u && path[2] >= 'A' && path[2] <= 'Z' && path[3] >= 'A' && path[3] <= 'Z') {
            *outCountryRaw = (uint16_t)(((uint16_t)path[2] << 8) | path[3]);
            *outSocialBits = MarcoAx101AliveLe16(path + 5u);
        } else if (pathSize >= 4u) {
            *outSocialBits = MarcoAx101AliveLe16(path + 2u);
        }
    }
    if (election && electionSize >= 24u) {
        uint32_t peerHeight = MarcoAx101AliveLe32(election + 16u);
        uint32_t metric = MarcoAx101AliveLe32(election + 20u);
        const uint8_t *topMaster = MarcoPeerUnicastMac(election) ? election : sync + 21u;
        const uint8_t *syncAddr = MarcoPeerUnicastMac(election + 6u) ? (election + 6u) : f->source;
        if (MarcoPeerUnicastMac(topMaster) && MarcoPeerUnicastMac(syncAddr) && peerHeight < 10u) {
            memcpy(s->topMaster, topMaster, 6u);
            memcpy(s->syncPeer, syncAddr, 6u);
            s->peerHeight = (uint8_t)peerHeight;
            s->masterMetric = metric >= 60u ? metric : 60u;
            s->masterCounter = MarcoAx101AliveLe32(election + 12u);
            s->directMaster = 1u;
        }
    }
    if (!s->directMaster && electV1) {
        uint8_t peerHeight = electV1[3];
        uint32_t metric = MarcoAx101AliveLe32(electV1 + 11u);
        const uint8_t *topMaster = MarcoPeerUnicastMac(electV1 + 5u) ? (electV1 + 5u) : sync + 21u;
        if (MarcoPeerUnicastMac(topMaster) && peerHeight < 10u) {
            memcpy(s->topMaster, topMaster, 6u);
            memcpy(s->syncPeer, f->source, 6u);
            s->peerHeight = peerHeight;
            s->masterMetric = metric >= 60u ? metric : 60u;
            s->masterCounter = 0u;
            s->directMaster = 1u;
        }
    }
    if (!s->directMaster && MarcoPeerUnicastMac(sync + 21u)) {
        memcpy(s->topMaster, sync + 21u, 6u);
        memcpy(s->syncPeer, f->source, 6u);
        s->peerHeight = 0u;
        s->masterMetric = 60u;
        s->masterCounter = 0u;
        s->directMaster = 1u;
    }
    return 1;
}

static inline void MarcoUmdfSyncPrimaryPeer(MarcoUmdfRadioEngine *r, uint64_t now100ns)
{
    static const uint8_t multiPeerMac[6] = { 0x02u, 0xffu, 0xffu, 0xffu, 0xffu, 0xfeu };
    const MarcoUmdfPeerTableEntry *best = NULL;
    unsigned i;
    if (!r || !r->multiPeerMode) return;
    memcpy(r->filter.peer, multiPeerMac, 6u);
    for (i = 0u; i < MarcoUmdfMaxPeers; ++i) {
        const MarcoUmdfPeerTableEntry *e = &r->peers[i];
        int eHasRecentData, bHasRecentData;
        if (!e->active || e->state.generation != r->runtime.generation ||
            now100ns < e->state.seen100ns ||
            now100ns - e->state.seen100ns >=
                (uint64_t)MarcoPeerActiveCycles * (uint64_t)MarcoPeerCycleUs * 10u) {
            continue;
        }
        if (!best) {
            best = e;
            continue;
        }
        eHasRecentData = e->lastData100ns != 0u && now100ns >= e->lastData100ns &&
            now100ns - e->lastData100ns < UINT64_C(150000000);
        bHasRecentData = best->lastData100ns != 0u && now100ns >= best->lastData100ns &&
            now100ns - best->lastData100ns < UINT64_C(150000000);
        if (eHasRecentData != bHasRecentData) {
            if (eHasRecentData) best = e;
            continue;
        }
        if (e->state.schedule.directMaster != best->state.schedule.directMaster) {
            if (e->state.schedule.directMaster) best = e;
            continue;
        }
        if (e->state.schedule.masterMetric > best->state.schedule.masterMetric ||
            (e->state.schedule.masterMetric == best->state.schedule.masterMetric &&
             e->state.seen100ns > best->state.seen100ns)) {
            best = e;
        }
    }
    if (best) {
        r->heardPeer = best->state;
        memcpy(r->primaryPeerMac, best->mac, 6u);
    } else {
        memset(&r->heardPeer, 0, sizeof(r->heardPeer));
        memset(r->primaryPeerMac, 0, sizeof(r->primaryPeerMac));
    }
    MarcoUmdfRefreshAirDiagSummary(r);
}

static inline int MarcoUmdfUpsertMultiPeer(MarcoUmdfRadioEngine *r,
    const MarcoAwdlRxEvent *frame, uint64_t airborne100ns, uint64_t now100ns)
{
    MarcoHeardSchedule schedule;
    uint16_t countryRaw = 0u, socialBits = 0u, sui = 0u;
    uint32_t bitmask = 0u;
    MarcoUmdfPeerTableEntry *slot = NULL;
    unsigned slotIdx = 0u, leftUs = 0u;
    uint16_t aw = 0u;
    const MarcoAwdlPhyPolicy *p = r->activePolicy ? &r->policy.active : &r->policy.receive;
    if (!r || !frame || !r->runtime.generation) return 0;
    if (!MarcoUmdfParseMultiPeerAction(frame, p, &schedule, &countryRaw, &socialBits, &sui, &bitmask)) {
        MarcoUmdfRecordDiagActionPacket(r, now100ns, frame, 0u);
        MarcoUmdfRefreshAirDiagSummary(r);
        return 0;
    }
    if (schedule.directMaster &&
        (!memcmp(schedule.topMaster, r->filter.local, 6u) ||
         !memcmp(schedule.syncPeer, r->filter.local, 6u) ||
         schedule.masterMetric < 60u)) {
        schedule.directMaster = 0u;
    }
    slot = MarcoUmdfFindPeerEntry(r, frame->source);
    if (slot && slot->state.generation == r->runtime.generation) {
        uint32_t delta = frame->gp2Microseconds - slot->state.gp2;
        if (!delta || delta >= 0x80000000u || airborne100ns < slot->state.seen100ns)
            return 0;
    }
    if (!slot) {
        slot = MarcoUmdfFindOrCreatePeerEntry(r, frame->source);
        if (!slot) return 0;
    }
    if (slot->state.generation != r->runtime.generation || (slot->rxActions & 7u) == 0u) {
        MarcoUmdfRecordDiagActionPacket(r, now100ns, frame, 1u);
    }
    MarcoUmdfSatInc(&slot->rxActions);
    if (countryRaw) slot->countryRaw = countryRaw;
    if (socialBits) slot->socialBitmap = socialBits;
    if (sui || bitmask) {
        slot->sui = sui;
        slot->serviceBitmask = bitmask;
    }
    slot->state.generation = r->runtime.generation;
    slot->state.seen100ns = airborne100ns;
    if (airborne100ns > slot->state.lastActive100ns)
        slot->state.lastActive100ns = airborne100ns;
    slot->state.gp2 = frame->gp2Microseconds;
    slot->state.sequence = frame->sequence;
    slot->state.channel = frame->channel;
    slot->state.operatingClass = r->phy.operatingClass;
    if (MarcoHeardPosition(&schedule, 0u, &slotIdx, &leftUs, &aw) && schedule.classes[slotIdx])
        slot->state.operatingClass = schedule.classes[slotIdx];
    slot->state.schedule = schedule;
    MarcoUmdfSyncPrimaryPeer(r, now100ns);
    return 1;
}

static inline int MarcoUmdfEnsureMultiPeerPortOpen(MarcoUmdfRadioEngine *r, uint64_t now100ns)
{
    static const uint8_t multiPeerMac[6] = { 0x02u, 0xffu, 0xffu, 0xffu, 0xffu, 0xfeu };
    MarcoUmdfPeerProof *p = &r->discoveryTx.proof;
    uint64_t epoch;
    if (!r || !r->multiPeerMode || !r->runtime.generation) return 0;
    memcpy(r->filter.peer, multiPeerMac, 6u);
    epoch = MarcoUmdfPortOwnerEpoch(r->lease, r->runtime.generation, now100ns);
    if (epoch != p->ownerEpoch || memcmp(p->peer, multiPeerMac, 6u) != 0) {
        if (p->ownerEpoch) {
            MarcoUmdfPortUnbind(r->lease);
            memset(p, 0, sizeof(*p));
        }
        r->runtime.portBound = r->runtime.bootstrapActive = 0u;
        if (!epoch) return 0;
        p->ownerEpoch = epoch;
        memcpy(p->peer, multiPeerMac, 6u);
    }
    if (!p->open && epoch && r->discoveryTx.qualified && r->discoveryTx.grant.stage == 4u &&
        r->runtime.phase == MarcoUmdfRtListening && r->runtime.powerState == 2u &&
        r->activePolicy && r->mac.phase == MarcoMacListening &&
        MarcoDiscoveryOwned(&r->discoveryTx.grant, &r->discoveryTx.radio) &&
        MarcoUmdfOpenPeerPort(r->lease, MarcoPortProven, r->runtime.generation, epoch,
            r->filter.local, multiPeerMac, now100ns)) {
        p->open = 1u;
        p->bound = 1u;
        p->openedAt100ns = now100ns;
        r->runtime.portBound = 1u;
        r->runtime.bootstrapActive = 0u;
        MarcoUmdfSatInc(&r->runtime.bootstrapOpens);
        MarcoUmdfSatInc(&r->runtime.portBindings);
    }
    return p->open != 0u;
}

static inline void MarcoUmdfDiscoveryRadioInit(MarcoUmdfDiscoveryRadioTx *tx,
    const MarcoAx101FirmwareLayout *layout, uint64_t generation, const uint8_t mac[6], uint8_t chains)
{
    memset(tx, 0, sizeof(*tx));
    if (!generation || !MarcoPeerSupports(layout) || !layout->stationExplicitMfp ||
        !MarcoPeerUnicastMac(mac) || !chains || (chains & ~3u)) return;
    tx->radio.generation = generation;
    tx->radio.queueMask[0] = 1u;
    tx->radio.txChains = chains;
    tx->radio.nvmRead = 1;
    memcpy(tx->radio.local, mac, 6);
    tx->qualified = 1;
}

static inline int MarcoUmdfDiscoveryRadioNext(MarcoUmdfDiscoveryRadioTx *tx,
    const MarcoUmdfAweStage *stage, uint8_t sequence, MarcoPeerCommand *cmd)
{
    MarcoPeerDmaMap dma;
    if (!tx->qualified || !stage || !stage->radioRingsReady) return 0;
    dma.tfd = stage->peerTfd.physical;
    dma.byteCount = stage->peerByteCount.physical;
    if (!MarcoPeerSeparateRings64(&dma)) return 0;
    if (!tx->grant.stage) {
        tx->radio.linkReady = 1;
        return MarcoDiscoveryStartVerified(&tx->grant, &tx->radio, MarcoDiscoveryMgmt, sequence, cmd, 1) ? 1 : -1;
    }
    if (tx->grant.stage == 2u)
        return MarcoDiscoveryAllocate64(&tx->grant, &tx->radio, &dma, sequence, cmd) ? 1 : -1;
    return tx->grant.stage == 5u ? -1 : 0;
}

static inline void MarcoUmdfRadioPeerForget(MarcoUmdfRadioEngine *r)
{
    MarcoUmdfPeerProof *proof = &r->discoveryTx.proof;
    r->runtime.portBound = r->runtime.bootstrapActive = 0;
    if (proof->ownerEpoch) {
        MarcoUmdfPortUnbind(r->lease);
        memset(proof, 0, sizeof(*proof));
    }
}

static inline void MarcoUmdfForgetPeer(MarcoUmdfRadioEngine *r)
{
    MarcoUmdfRadioPeerForget(r);
    r->discoveryTx.pendingHomeMif = 0;
    r->discoveryTx.homeMifs = 0;
    r->discoveryTx.pendingTicket = 0;
    r->discoveryTx.retryNotBefore100ns = 0;
    r->discoveryTx.unicastRetries = 0;
    memset(r->peers, 0, sizeof(r->peers));
    memset(r->primaryPeerMac, 0, sizeof(r->primaryPeerMac));
    MarcoForgetHeardPeer(&r->heardPeer, &r->filter);
    if (r->multiPeerMode) {
        static const uint8_t multiPeerMac[6] = { 0x02u, 0xffu, 0xffu, 0xffu, 0xffu, 0xfeu };
        memcpy(r->filter.peer, multiPeerMac, 6u);
    }
    MarcoUmdfRefreshAirDiagSummary(r);
}

static inline int MarcoUmdfHasActivePeerPort(const MarcoUmdfRadioEngine *r)
{
    return r && (r->discoveryTx.proof.open || r->discoveryTx.proof.bound);
}

static inline void MarcoUmdfClearPeerFromCooldown(MarcoUmdfDiscoveryRadioTx *tx, const uint8_t peer[6])
{
    unsigned i;
    if (!tx || !peer) return;
    for (i = 0; i < MarcoUmdfCooldownSlots; ++i) {
        if (tx->cooldown[i].active && memcmp(tx->cooldown[i].peer, peer, 6u) == 0)
            tx->cooldown[i].active = 0;
    }
}

static inline void MarcoUmdfRecordPeerCooldown(MarcoUmdfDiscoveryRadioTx *tx, const uint8_t peer[6],
    uint64_t now100ns, int wasBound)
{
    unsigned i, slot = 0;
    int found = 0;
    if (!tx || !peer || !MarcoPeerUnicastMac(peer)) return;
    for (i = 0; i < MarcoUmdfCooldownSlots; ++i) {
        if (tx->cooldown[i].active && memcmp(tx->cooldown[i].peer, peer, 6u) == 0) {
            slot = i;
            found = 1;
            break;
        }
    }
    if (!found) {
        slot = tx->cooldownCursor % MarcoUmdfCooldownSlots;
        tx->cooldownCursor = (uint8_t)((slot + 1u) % MarcoUmdfCooldownSlots);
    }
    memcpy(tx->cooldown[slot].peer, peer, 6u);
    tx->cooldown[slot].until100ns = now100ns +
        (wasBound ? MARCO_UMDF_PEER_COOLDOWN_100NS : MARCO_UMDF_UNBOUND_COOLDOWN_100NS);
    tx->cooldown[slot].active = 1u;
    tx->lastRotation100ns = now100ns;
}

static inline int MarcoUmdfIsPeerCooledDown(MarcoUmdfRadioEngine *r, const uint8_t peer[6],
    uint64_t now100ns)
{
    unsigned i;
    int matched = 0;
    if (!r || !peer) return 0;
    for (i = 0; i < MarcoUmdfCooldownSlots; ++i) {
        if (r->discoveryTx.cooldown[i].active) {
            if (r->discoveryTx.cooldown[i].until100ns <= now100ns) {
                r->discoveryTx.cooldown[i].active = 0;
            } else if (memcmp(r->discoveryTx.cooldown[i].peer, peer, 6u) == 0) {
                matched = 1;
            }
        }
    }
    if (!matched) return 0;
    /* If no other peer claimed the channel within 1.2s after rotation, clear cooldown
     * so a single-device room recovers quickly instead of waiting 35s. */
    if (!r->heardPeer.generation && r->discoveryTx.lastRotation100ns != 0u &&
        now100ns >= r->discoveryTx.lastRotation100ns &&
        now100ns - r->discoveryTx.lastRotation100ns >= MARCO_UMDF_COOLDOWN_QUIET_RESET_100NS) {
        memset(r->discoveryTx.cooldown, 0, sizeof(r->discoveryTx.cooldown));
        r->discoveryTx.lastRotation100ns = 0u;
        return 0;
    }
    return 1;
}

static inline int MarcoUmdfPeerHasPendingTcpHandshake(const MarcoUmdfPeerProof *p, uint64_t now100ns)
{
    return p && ((p->tcp.clientPort != 0u && p->tcp.until > now100ns) || (p->outbound.until > now100ns));
}

static inline int MarcoUmdfNonTcpDwellExpired(const MarcoUmdfRadioEngine *r, uint64_t now100ns)
{
    const MarcoUmdfPeerProof *p;
    if (!r || !r->heardPeer.generation) return 0;
    p = &r->discoveryTx.proof;
    return p->open && !p->tcpProven && !r->discoveryTx.pendingTx &&
        !MarcoUmdfPeerHasPendingTcpHandshake(p, now100ns) &&
        p->discoveryGraceUntil100ns != 0u && now100ns >= p->discoveryGraceUntil100ns;
}

static inline int MarcoUmdfCanPreemptSilentPeer(const MarcoUmdfRadioEngine *r, uint64_t now100ns)
{
    const MarcoUmdfPeerProof *p;
    if (!r || !r->heardPeer.generation || r->runtime.phase == MarcoUmdfRtPhy) return 0;
    p = &r->discoveryTx.proof;
    return p->open && !p->bound && !p->tcpProven && !p->trafficSeen && !r->discoveryTx.pendingTx &&
        !MarcoUmdfPeerHasPendingTcpHandshake(p, now100ns) &&
        now100ns >= p->openedAt100ns &&
        now100ns - p->openedAt100ns >= MARCO_UMDF_IDLE_PREEMPT_100NS;
}

static inline int MarcoIsPeerMdnsQuestionName(const uint8_t *dns, size_t size, size_t *at, char out[96])
{
    size_t pos = *at, used = 0;
    unsigned jumps = 0;
    int followed = 0;
    while (pos < size) {
        unsigned len = dns[pos++];
        if (!len) {
            if (!followed) *at = pos;
            out[used] = 0;
            return used != 0;
        }
        if ((len & 0xc0u) == 0xc0u) {
            unsigned off;
            if (pos >= size || ++jumps > 12u) return 0;
            off = ((len & 63u) << 8) | dns[pos++];
            if (off < 12u || off >= pos - 2u) return 0;
            if (!followed) *at = pos;
            followed = 1;
            pos = off;
            continue;
        }
        if ((len & 0xc0u) != 0u || len > 63u || len > size - pos || used + len + 1u >= 96u)
            return 0;
        if (used) out[used++] = '.';
        while (len--) {
            uint8_t c = dns[pos++];
            if (c >= 'A' && c <= 'Z') c = (uint8_t)(c + ('a' - 'A'));
            if (c < 0x20u || c >= 0x7fu) return 0;
            out[used++] = (char)c;
        }
    }
    return 0;
}

static inline int MarcoIsHex12LocalHost(const char *name, size_t len)
{
    unsigned i;
    if (!name || len != 18u || strcmp(name + 12u, ".local") != 0) return 0;
    for (i = 0u; i < 12u; ++i) {
        char c = name[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return 0;
    }
    return 1;
}

static inline int MarcoIsPeerShareSheetMdnsQuery(const uint8_t *dns, size_t n)
{
    size_t pos = 12u;
    unsigned questions, i;
    char name[96];
    if (!dns || n < 12u || (dns[2] & 0x80u) != 0u) return 0;
    questions = MarcoDiscoveryBe16(dns + 4u);
    if (!questions || questions > 32u) return 0;
    for (i = 0; i < questions; ++i) {
        size_t len;
        if (!MarcoIsPeerMdnsQuestionName(dns, n, &pos, name) || pos + 4u > n) return 0;
        pos += 4u;
        len = strlen(name);
        if (!strcmp(name, "_airdrop._tcp.local") ||
            !strcmp(name, "_services._dns-sd._udp.local") ||
            !strcmp(name, "_asquic._udp.local") ||
            !strcmp(name, "_continuity._tcp.local") ||
            !strcmp(name, "marcodrop.local") ||
            MarcoIsHex12LocalHost(name, len) ||
            (len > sizeof("._airdrop._tcp.local") - 1u &&
             !strcmp(name + len - (sizeof("._airdrop._tcp.local") - 1u), "._airdrop._tcp.local")) ||
            (len > sizeof("._asquic._udp.local") - 1u &&
             !strcmp(name + len - (sizeof("._asquic._udp.local") - 1u), "._asquic._udp.local")) ||
            (len > sizeof("._continuity._tcp.local") - 1u &&
             !strcmp(name + len - (sizeof("._continuity._tcp.local") - 1u), "._continuity._tcp.local"))) {
            return 1;
        }
    }
    return 0;
}

static inline int MarcoIsPeerAirDropMdnsQuery(const uint8_t *dns, size_t n)
{
    return MarcoIsPeerShareSheetMdnsQuery(dns, n);
}

static inline void MarcoUmdfExtendDiscoveryGrace(MarcoUmdfPeerProof *p, uint64_t now100ns)
{
    uint64_t candidate, ceiling;
    if (!p || p->tcpProven) return;
    p->trafficSeen = 1u;
    candidate = now100ns + MARCO_UMDF_UNPROVEN_EXTEND_100NS;
    ceiling = p->openedAt100ns + MARCO_UMDF_UNPROVEN_MAX_DWELL_100NS;
    if (candidate > ceiling) candidate = ceiling;
    if (candidate > p->discoveryGraceUntil100ns) p->discoveryGraceUntil100ns = candidate;
}

static inline void MarcoUmdfExpirePeer(MarcoUmdfRadioEngine *r, uint64_t observed100ns)
{
    if (r->multiPeerMode) {
        if (r->runtime.phase != MarcoUmdfRtPhy &&
            !MarcoUmdfLeaseUntil(r->lease, r->runtime.generation, observed100ns)) {
            if (r->discoveryTx.proof.ownerEpoch || r->heardPeer.generation)
                MarcoUmdfForgetPeer(r);
        } else {
            MarcoUmdfSyncPrimaryPeer(r, observed100ns);
            (void)MarcoUmdfEnsureMultiPeerPortOpen(r, observed100ns);
        }
        return;
    }
    if (r->heardPeer.generation &&
        (!MarcoHeardPeerAlive(&r->heardPeer, r->runtime.generation, observed100ns,
             MarcoUmdfHasActivePeerPort(r)) ||
         !MarcoUmdfLeaseUntil(r->lease, r->runtime.generation, observed100ns))) {
        MarcoUmdfForgetPeer(r);
    } else if (MarcoUmdfNonTcpDwellExpired(r, observed100ns)) {
        int wasBound = r->discoveryTx.proof.bound != 0u;
        MarcoUmdfRecordPeerCooldown(&r->discoveryTx, r->filter.peer, observed100ns, wasBound);
        MarcoUmdfForgetPeer(r);
    }
}

/* Owly SPEC AWDL-16 & owl-03: multi-channel nodes keep a 16 TU guard on multicast
 * and restrict multicast to slots 0 and 10; a single-channel node (AWDL-12, e.g.
 * fixed 6/81) sends multicast in any phase-locked slot clear of the 3 TU guard,
 * since a peer's 1-AW visit shifts dynamically while making room for fixed peers. */
static inline uint64_t MarcoUmdfPeerWindowUntil(const MarcoUmdfRadioEngine *r,
    uint64_t now100ns, int group)
{
    const MarcoHeardPeer *peer = &r->heardPeer;
    int singleChannel = MarcoSingleChannelPolicy(&r->policy.active);
    int multiCycle = singleChannel && MarcoUmdfHasActivePeerPort(r);
    unsigned maxCycles = multiCycle ? (unsigned)MarcoPeerActiveCycles : 1u;
    unsigned slot, left, guard = (group && !singleChannel) ? 16384u : 3072u;
    uint16_t aw;
    uint32_t elapsed;
    uint64_t limit, until;
    if (r->multiPeerMode) {
        if (!r->activePolicy || r->mac.phase != MarcoMacListening || r->mac.waiting ||
            !MarcoAwdlPhyCanUseClass(&r->phy, &r->policy.active, r->mac.channel, r->mac.operatingClass))
            return 0;
        if (MarcoHeardScheduleActive(peer, r->runtime.generation, now100ns, (unsigned)MarcoPeerActiveCycles)) {
            guard = group ? 6144u : 3072u;
            elapsed = (uint32_t)((now100ns - peer->seen100ns) / 10u);
            if (!MarcoHeardPositionMulti(&peer->schedule, elapsed, (unsigned)MarcoPeerActiveCycles,
                    &slot, &left, &aw) ||
                (!singleChannel && peer->schedule.channels[slot] != r->mac.channel) ||
                left <= guard || MarcoPeerSlotUs - left < guard)
                return 0;
            until = peer->seen100ns + 10u * (elapsed + left - guard);
            limit = peer->seen100ns + 10u * (uint64_t)MarcoPeerActiveCycles * (uint64_t)MarcoPeerCycleUs;
            return until < limit ? until : limit;
        }
        if (!peer->generation && (group || singleChannel) && r->discoveryTx.clockStarted &&
            now100ns / 10u >= r->discoveryTx.epochUs) {
            uint64_t ownElapsed = now100ns / 10u - r->discoveryTx.epochUs;
            left = MarcoPeerSlotUs - (unsigned)(ownElapsed % MarcoPeerSlotUs);
            guard = group ? 6144u : 3072u;
            if (left <= guard || MarcoPeerSlotUs - left < guard) return 0;
            return now100ns + 10u * (uint64_t)(left - guard);
        }
        return 0;
    }
    if (!MarcoHeardScheduleActive(peer, r->runtime.generation, now100ns, maxCycles) ||
        !r->activePolicy || r->mac.phase != MarcoMacListening || r->mac.waiting ||
        !MarcoAwdlPhyCanUseClass(&r->phy, &r->policy.active, r->mac.channel, r->mac.operatingClass))
        return 0;
    elapsed = (uint32_t)((now100ns - peer->seen100ns) / 10u);
    if (!MarcoHeardPositionMulti(&peer->schedule, elapsed, maxCycles, &slot, &left, &aw) ||
        ((!group || !singleChannel) &&
         (peer->schedule.channels[slot] != r->mac.channel ||
          peer->schedule.classes[slot] != r->mac.operatingClass)) ||
        (group && !singleChannel && slot != 0u && slot != 10u) ||
        left <= guard || MarcoPeerSlotUs - left < guard)
        return 0;
    until = peer->seen100ns + 10u * (elapsed + left - guard);
    limit = peer->seen100ns + 10u * (uint64_t)maxCycles * (uint64_t)MarcoPeerCycleUs;
    return until < limit ? until : limit;
}

static inline int MarcoScheduleHasChannel(const MarcoHeardSchedule *s, uint8_t ch)
{
    unsigned i;
    if (!s || !ch) return 0;
    for (i = 0u; i < 16u; ++i) {
        if (s->channels[i] == ch) return 1;
    }
    return 0;
}

static inline int MarcoUmdfCanAttemptMultiPeerUnicast(const MarcoUmdfRadioEngine *r)
{
    return r && r->multiPeerMode && r->activePolicy &&
        r->mac.phase == MarcoMacListening && !r->mac.waiting &&
        MarcoAwdlPhyCanUseClass(&r->phy, &r->policy.active, r->mac.channel, r->mac.operatingClass);
}

static inline uint64_t MarcoUmdfUnicastWindowUntilForPeer(const MarcoUmdfRadioEngine *r,
    const uint8_t destMac[6], uint64_t now100ns)
{
    const MarcoUmdfPeerTableEntry *de = NULL;
    int singleChannel;
    unsigned i;
    if (!r || !r->activePolicy || r->mac.phase != MarcoMacListening || r->mac.waiting ||
        !MarcoAwdlPhyCanUseClass(&r->phy, &r->policy.active, r->mac.channel, r->mac.operatingClass))
        return 0;
    singleChannel = MarcoSingleChannelPolicy(&r->policy.active);
    if (destMac) {
        for (i = 0u; i < MarcoUmdfMaxPeers; ++i) {
            if (r->peers[i].active && memcmp(r->peers[i].mac, destMac, 6u) == 0) {
                de = &r->peers[i];
                break;
            }
        }
    }
    if (de && de->active) {
        if (de->state.channel == r->mac.channel &&
            now100ns >= de->state.lastActive100ns &&
            now100ns - de->state.lastActive100ns <= 450000u) {
            return now100ns + 150000u;
        }
        if (de->state.generation == r->runtime.generation &&
            MarcoHeardScheduleActive(&de->state, r->runtime.generation, now100ns, (unsigned)MarcoPeerActiveCycles)) {
            unsigned slot = 0u, left = 0u, guard = 3072u;
            uint16_t aw = 0u;
            uint32_t elapsed = (uint32_t)((now100ns - de->state.seen100ns) / 10u);
            int activeFlow = singleChannel &&
                !MarcoScheduleHasChannel(&de->state.schedule, r->mac.channel) &&
                de->lastData100ns != 0u &&
                now100ns >= de->lastData100ns && now100ns - de->lastData100ns <= 30000000u;
            if (MarcoHeardPositionMulti(&de->state.schedule, elapsed, (unsigned)MarcoPeerActiveCycles,
                    &slot, &left, &aw) &&
                (de->state.schedule.channels[slot] == r->mac.channel || activeFlow) &&
                left > guard && MarcoPeerSlotUs - left >= guard) {
                uint64_t until = de->state.seen100ns + 10u * (elapsed + left - guard);
                uint64_t limit = de->state.seen100ns + 10u * (uint64_t)MarcoPeerActiveCycles * (uint64_t)MarcoPeerCycleUs;
                return until < limit ? until : limit;
            }
            return 0;
        }
    }
    if (singleChannel) return now100ns + 150000u;
    return MarcoUmdfPeerWindowUntil(r, now100ns, 0);
}

static inline MarcoUmdfPeerTableEntry *MarcoUmdfPickMultiPeerProbeTarget(MarcoUmdfRadioEngine *r,
    uint64_t now100ns, uint64_t *outEnd100ns)
{
    MarcoUmdfPeerTableEntry *best = NULL;
    uint64_t bestEnd = 0u;
    unsigned i;
    if (outEnd100ns) *outEnd100ns = 0u;
    if (!r || !r->multiPeerMode || !MarcoUmdfCanAttemptMultiPeerUnicast(r)) return NULL;
    /* Keep the shared TX ring and airtime 100% clear of background neighbor probes
     * while any peer has an active TCP/TLS/HTTP exchange in progress (15 s window). */
    for (i = 0u; i < MarcoUmdfMaxPeers; ++i) {
        const MarcoUmdfPeerTableEntry *te = &r->peers[i];
        if (te->active && te->state.generation == r->runtime.generation &&
            te->lastTcp100ns != 0u && now100ns >= te->lastTcp100ns &&
            now100ns - te->lastTcp100ns < UINT64_C(150000000)) {
            return NULL;
        }
    }
    for (i = 0u; i < MarcoUmdfMaxPeers; ++i) {
        MarcoUmdfPeerTableEntry *e = &r->peers[i];
        uint64_t winEnd;
        int eData, bData;
        if (!e->active || e->state.generation != r->runtime.generation ||
            now100ns < e->state.seen100ns ||
            now100ns - e->state.seen100ns >=
                (uint64_t)MarcoPeerActiveCycles * (uint64_t)MarcoPeerCycleUs * 10u ||
            now100ns < e->nextProbe100ns) {
            continue;
        }
        winEnd = MarcoUmdfUnicastWindowUntilForPeer(r, e->mac, now100ns);
        if (winEnd <= now100ns + MarcoMinimumExchange100ns(MarcoNeighborProbeBytes, 0))
            continue;
        if (!best) {
            best = e;
            bestEnd = winEnd;
            continue;
        }
        eData = e->lastData100ns != 0u && now100ns >= e->lastData100ns &&
            now100ns - e->lastData100ns < UINT64_C(150000000);
        bData = best->lastData100ns != 0u && now100ns >= best->lastData100ns &&
            now100ns - best->lastData100ns < UINT64_C(150000000);
        if (eData != bData) {
            if (eData) { best = e; bestEnd = winEnd; }
            continue;
        }
        if ((e->probeCount < 2u) != (best->probeCount < 2u)) {
            if (e->probeCount < 2u) { best = e; bestEnd = winEnd; }
            continue;
        }
        if (e->nextProbe100ns < best->nextProbe100ns) {
            best = e;
            bestEnd = winEnd;
        }
    }
    if (best && outEnd100ns) *outEnd100ns = bestEnd;
    return best;
}

static inline void MarcoUmdfRadioFault(MarcoUmdfRadioEngine *r, int32_t reason)
{
    r->diag.lastFaultStatus = reason;
    if (r->diag.faultReason == MarcoUmdfFaultReasonNone) {
        if (reason == MARCO_STATUS_DEVICE_POWERED_OFF || reason == MARCO_STATUS_DEVICE_HARDWARE_ERROR) {
            r->diag.faultStage = MarcoUmdfFaultStageRegOrRfKill;
            r->diag.faultReason = MarcoUmdfFaultReasonPoweredOffOrHwError;
        } else if (reason == MARCO_STATUS_IO_TIMEOUT) {
            r->diag.faultReason = MarcoUmdfFaultReasonCommandTimeout;
        } else {
            r->diag.faultStage = MarcoUmdfFaultStageRxDrain;
            r->diag.faultReason = MarcoUmdfFaultReasonMalformedReply;
        }
    }
    MarcoUmdfLeaseEndGeneration(r->lease);
    MarcoBoardPolicyRevoke(&r->policy);
    MarcoAwdlPhyInvalidate(&r->phy);
    MarcoAwdlMacInvalidate(&r->mac);
    r->runtime.phase = MarcoUmdfRtFault;
    r->runtime.status = reason;
    r->runtime.allowedSocial20 = r->runtime.channel = r->runtime.setupReason = 0;
    r->runtime.discoveryState = 0;
    r->firstDrain = 0;
    r->commandDeadline100ns = 0;
    r->discoveryTx.clockStarted = 0;
    MarcoUmdfForgetPeer(r);
    memset(&r->filter, 0, sizeof(r->filter));
}

static inline int MarcoUmdfBoardPolicyBuild(const MarcoInitState *s, uint64_t epoch,
    uint8_t imageRxMask, int platformCleared, MarcoBoardPolicy *out)
{
    return MarcoBoardPolicyBuild(s, epoch, imageRxMask, platformCleared, out);
}

static inline void MarcoUmdfStartRuntime(void *io, const MarcoUmdfBootIoOps *ops,
    MarcoUmdfRadioEngine *r, const MarcoInitState *init,
    const MarcoAx101FirmwareLayout *fw, int32_t platformStatus, uint64_t generation)
{
    static const uint8_t socialLegacy[] = { 44u, 149u, 6u };
    static const uint8_t socialAuto[] = { 149u, 44u, 6u };
    const uint8_t *social = r->multiPeerMode ? socialAuto : socialLegacy;
    const MarcoAwdlPhyPolicy *policy;
    unsigned i;
    uint8_t local[6], ch, op;

    r->homeChannel = r->homeClass = 0;
    r->followChange = 0;
    r->discoveryTx.clockStarted = 0;
    r->runtime.generation = generation;
    r->runtime.phase = MarcoUmdfRtControl;
    r->runtime.platformStatus = platformStatus;
    MarcoUmdfLeaseOpenGeneration(r->lease, generation);
    r->firstDrain = 1;

    if (r->init.currentMccStatus != 0 || init->regulatoryStale) {
        r->runtime.setupReason = MarcoUmdfCurrentProfileUnavailable;
        return;
    }
    if (!MarcoAx101SupportsAwdlPhy(fw) || fw->rxMpduNotificationVersion != 5u ||
        !MarcoPowerBegin(&r->power, fw, generation)) {
        r->runtime.setupReason = MarcoUmdfPhyAbiUnavailable;
        return;
    }
    r->runtime.powerState = 1u;
    if (!MarcoUmdfBoardPolicyBuild(init, generation, fw->imageRxAntennas,
            platformStatus == 0 ? 1 : 0, &r->policy)) {
        r->runtime.setupReason = MarcoUmdfNoUsableChannel;
        return;
    }
    if (r->multiPeerMode &&
        (MarcoAwdlPhyPermitted(&r->policy.active, 149u) ||
         MarcoAwdlPhyPermitted(&r->policy.active, 44u))) {
        /* SoF/HR1 89.6b44fa0b.0 (mldSupport=1, bindingCdbSupport=1, cdbSupport=0):
         * cross-band PHY_CONTEXT_CMD requires FW_CTXT_ACTION_REMOVE, which asserts
         * uCode while MLD link 0 + snif_sta + TVQM TXQ are active on phy_id 0.
         * Keep the active/receive policy strictly on 5 GHz (149/44 80 MHz) whenever
         * 5 GHz LAR permits social AWDL; fall back to Ch 6 only when 5 GHz is absent. */
        r->policy.active.allowed[0] = 0u;
        r->policy.active.allowed[1] &= 0xc0u;
        r->policy.receive.allowed[0] = 0u;
        r->policy.receive.allowed[1] &= 0xc0u;
    }
    for (i = 0; i < 3u; ++i) {
        ch = social[i];
        if (MarcoAwdlPhyPermitted(&r->policy.active, ch))
            r->runtime.allowedSocial20 |= (ch == 6u ? 1u : (ch == 44u ? 2u : 4u));
    }
    r->activePolicy = (uint8_t)(r->runtime.allowedSocial20 != 0u);
    policy = r->activePolicy ? &r->policy.active : &r->policy.receive;
    for (i = 0; i < 3u; ++i) {
        ch = social[i];
        if (!MarcoAwdlPhyPermitted(policy, ch)) continue;
        op = (ch >= 36u && MarcoAwdlPhyPermittedClass(policy, ch, 128u)) ?
            128u : MarcoAwdlPhy20Class(ch);
        if (!MarcoAwdlPhyBeginClass(&r->phy, policy, ch, op)) break;
        r->homeChannel = ch;
        r->homeClass = op;
        if (!r->activePolicy) {
            if (MarcoUmdfReadLocalAddress(io, ops, local) == 0) {
                memcpy(r->filter.local, local, 6);
            }
            r->runtime.setupReason = (platformStatus == 0) ?
                MarcoUmdfPassiveChannelsOnly : MarcoUmdfPlatformUnresolved;
        } else if (MarcoUmdfReadLocalAddress(io, ops, local) != 0) {
            r->runtime.setupReason = MarcoUmdfAddressUnavailable;
        } else if (!MarcoAwdlMacBegin(&r->mac, fw, local, generation)) {
            r->runtime.setupReason = MarcoUmdfListenerAbiUnavailable;
        } else {
            memcpy(r->filter.local, local, 6);
            if (r->multiPeerMode) {
                static const uint8_t multiPeerMac[6] = { 0x02u, 0xffu, 0xffu, 0xffu, 0xffu, 0xfeu };
                memcpy(r->filter.peer, multiPeerMac, 6u);
            }
            MarcoUmdfDiscoveryRadioInit(&r->discoveryTx, fw, generation, local,
                (uint8_t)r->init.appliedTxChains);
            r->runtime.setupReason = MarcoUmdfConfiguring;
            MarcoUmdfRefreshAirDiagSummary(r);
        }
        return;
    }
    r->runtime.setupReason = MarcoUmdfNoUsableChannel;
}

static inline int32_t MarcoUmdfPostDiscoveryProducer(void *io, const MarcoUmdfBootIoOps *ops,
    MarcoUmdfRadioEngine *r, uint32_t pendingIrqMask, uint16_t queue, uint16_t producer,
    uint64_t deadline100ns)
{
    uint32_t rev, gp, fh, hw;
    uint64_t now100ns;
    const MarcoDiscoveryGrant *grant = &r->discoveryTx.grant;
    if (!r->dmaExposed || !r->stage.radioRingsReady ||
        !MarcoHasDataQueue(r->discoveryTx.radio.queueMask, queue) ||
        queue != grant->queue || producer != (uint16_t)(grant->pointer + 1u) ||
        grant->kind != MarcoDiscoveryMgmt || grant->stage != 4u ||
        !r->activePolicy || r->runtime.phase != MarcoUmdfRtListening || r->runtime.powerState != 2u ||
        !MarcoDiscoveryOwned(grant, &r->discoveryTx.radio) || r->runtime.generation != grant->generation ||
        r->cancelRequested)
        return MARCO_STATUS_INVALID_DEVICE_STATE;
    if (!ops->present(io)) return MARCO_STATUS_DEVICE_NOT_CONNECTED;
    rev = ops->read32(io, MarcoUmdfCsrHwRev);
    if (MarcoUmdfCsrBad(rev) || rev != 0x430u) return MARCO_STATUS_DEVICE_NOT_CONNECTED;
    gp = ops->read32(io, MarcoUmdfCsrGpControl);
    fh = ops->read32(io, MarcoUmdfCsrFlowCauses);
    hw = ops->read32(io, MarcoUmdfCsrHwCauses);
    if (MarcoUmdfCsrBad(gp) || MarcoUmdfCsrBad(fh) || MarcoUmdfCsrBad(hw))
        return MARCO_STATUS_DEVICE_NOT_CONNECTED;
    if (!(gp & 0x08000000u) || (hw & (MARCO_HW_RFKILL | MARCO_HW_ERRORS)) ||
        (fh & MARCO_FLOW_ERR))
        return MARCO_STATUS_DEVICE_POWERED_OFF;
    now100ns = MarcoUmdfNow100ns(io, ops);
    if ((fh & MARCO_FLOW_RX) || pendingIrqMask != 0u ||
        (r->peekPendingIrqs && r->peekPendingIrqs(io) != 0u) ||
        now100ns == UINT64_MAX || now100ns >= deadline100ns)
        return MARCO_STATUS_RETRY;
    ops->memoryBarrier(io);
    if (!ops->write32(io, MarcoUmdfCsrTxDoorbell, ((uint32_t)queue << 16) | producer))
        return MARCO_STATUS_DEVICE_NOT_CONNECTED;
    return MARCO_STATUS_SUCCESS;
}

static inline int32_t MarcoUmdfPublishListener(void *io, const MarcoUmdfBootIoOps *ops,
    MarcoUmdfRadioEngine *r, uint32_t pendingIrqMask, MarcoUmdfFramePurpose purpose,
    uint64_t ticket, uint64_t tick100ns, uint64_t deadline100ns)
{
    MarcoUmdfDiscoveryRadioTx *tx = &r->discoveryTx;
    MarcoUmdfRuntimeObservation *obs = &r->runtime;
    MarcoPeerPagedRingView view;
    uint64_t now100ns;
    int canPublish = 0;
    int32_t status;

    view.tfds = r->stage.peerTfd.cpu;
    view.counts = r->stage.peerByteCount.cpu;
    view.commands = r->stage.peerCommands.cpu;
    view.commandBase = r->stage.peerCommands.physical;
    view.bodyPages = r->stage.peerBodyPtrs;
    view.bodyBases = r->stage.peerBodyPhys;
    view.bodySlotCount = MarcoMgmtRingDepth;

    if (!MarcoWritePreparedTfdPaged(&view, &tx->prepared, tx->grant.queue, MarcoMgmtRingDepth, tx->grant.pointer))
        return MARCO_STATUS_DEVICE_CONFIGURATION_ERROR;

    if (!r->lease) return MARCO_STATUS_RETRY;
    MarcoUmdfLeaseLock(r->lease);
    now100ns = MarcoUmdfNow100ns(io, ops);
    if (now100ns != UINT64_MAX && !r->lease->cancelling &&
        MarcoLeaseCanPublish(&r->lease->state, obs->generation, now100ns, deadline100ns)) {
        if (ticket) {
            if (MarcoUmdfPortPeerMatchesLocked(r->lease, obs->generation, tx->proof.peer, now100ns)) {
                MarcoPortPacket *matched = MarcoPortFindTicket(&r->lease->port, &r->lease->port.tx, ticket, now100ns);
                if (matched) canPublish = 1;
            }
        } else {
            canPublish = 1;
        }
        if (canPublish && (purpose == MarcoUmdfSendProbe || purpose == MarcoUmdfSendGroupProbe ||
                purpose == MarcoUmdfSendNeighborAnswer) &&
            r->lease->portEpoch != tx->proof.ownerEpoch) {
            canPublish = 0;
        }
    }
    if (!canPublish) {
        MarcoUmdfLeaseUnlock(r->lease);
        return MARCO_STATUS_RETRY;
    }
    status = MarcoUmdfPostDiscoveryProducer(io, ops, r, pendingIrqMask,
        tx->grant.queue, (uint16_t)(tx->grant.pointer + 1u), deadline100ns);
    if (status == 0) {
        ++tx->grant.pointer;
        tx->pendingTx = 1;
        tx->completionDeadline = tick100ns + 20000000u;
        tx->pendingPurpose = purpose;
        if (purpose == MarcoUmdfSendAnnouncement) {
            obs->discoveryState = 3u;
            MarcoUmdfSatInc(&obs->discoverySubmitted);
        } else {
            MarcoUmdfSatInc(&obs->dataSubmitted);
        }
    }
    MarcoUmdfLeaseUnlock(r->lease);
    return status;
}

static inline int MarcoUmdfTrackPeerOwner(MarcoUmdfRadioEngine *r, uint64_t now100ns)
{
    MarcoUmdfPeerProof *p = &r->discoveryTx.proof;
    uint64_t epoch;
    if (!r->runtime.generation || r->heardPeer.generation != r->runtime.generation ||
        !MarcoPeerUnicastMac(r->filter.peer)) return 0;
    epoch = MarcoUmdfPortOwnerEpoch(r->lease, r->runtime.generation, now100ns);
    if (epoch != p->ownerEpoch || memcmp(r->filter.peer, p->peer, 6)) {
        MarcoUmdfRadioPeerForget(r);
        if (!epoch) return 0;
        p->ownerEpoch = epoch;
        memcpy(p->peer, r->filter.peer, 6);
    }
    if (!p->open && epoch && r->discoveryTx.qualified && r->discoveryTx.grant.stage == 4u &&
        r->runtime.phase == MarcoUmdfRtListening && r->runtime.powerState == 2u && r->activePolicy &&
        r->mac.phase == MarcoMacListening && MarcoDiscoveryOwned(&r->discoveryTx.grant, &r->discoveryTx.radio) &&
        MarcoUmdfOpenPeerPort(r->lease, MarcoPortDiscovering, r->runtime.generation, epoch,
            r->filter.local, p->peer, now100ns)) {
        p->open = 1;
        p->openedAt100ns = now100ns;
        p->discoveryGraceUntil100ns = now100ns + MARCO_UMDF_UNPROVEN_DWELL_100NS;
        r->runtime.bootstrapActive = 1u;
        MarcoUmdfSatInc(&r->runtime.bootstrapOpens);
    }
    return epoch != 0u;
}

static inline int MarcoUmdfCurrentOwner(MarcoUmdfRadioEngine *r, uint64_t now100ns)
{
    MarcoUmdfPeerProof *p = &r->discoveryTx.proof;
    return p->ownerEpoch && r->heardPeer.generation == r->runtime.generation &&
        !memcmp(p->peer, r->filter.peer, 6) &&
        p->ownerEpoch == MarcoUmdfPortOwnerEpoch(r->lease, r->runtime.generation, now100ns);
}

static inline void MarcoUmdfBindProvenPeer(MarcoUmdfRadioEngine *r, uint64_t now100ns)
{
    MarcoUmdfPeerProof *p = &r->discoveryTx.proof;
    MarcoTcpProof *t = &p->tcp;
    int tcp = MarcoTcpIsProven(t, now100ns);
    int nd = p->reported && p->answered && p->until > now100ns;
    if (p->open && !p->bound && (tcp || nd) && MarcoUmdfCurrentOwner(r, now100ns) &&
        MarcoUmdfOpenPeerPort(r->lease, MarcoPortProven, r->runtime.generation, p->ownerEpoch,
            r->filter.local, p->peer, now100ns)) {
        p->bound = 1;
        r->runtime.portBound = 1u;
        r->runtime.bootstrapActive = 0u;
        MarcoUmdfSatInc(&r->runtime.portBindings);
        if (tcp) {
            p->tcpProven = 1;
            MarcoUmdfClearPeerFromCooldown(&r->discoveryTx, p->peer);
            MarcoUmdfSatInc(&r->runtime.tcpHandshakes);
            (void)MarcoUmdfPortReceive(r->lease, r->runtime.generation, p->peer,
                t->finalAck, t->finalBytes, now100ns);
        } else {
            uint64_t boundFloor = now100ns + MARCO_UMDF_BOUND_DWELL_100NS;
            uint64_t ceiling = p->openedAt100ns + MARCO_UMDF_UNPROVEN_MAX_DWELL_100NS;
            if (boundFloor > ceiling) boundFloor = ceiling;
            if (boundFloor > p->discoveryGraceUntil100ns)
                p->discoveryGraceUntil100ns = boundFloor;
        }
        t->finalBytes = 0;
    }
}

static inline int MarcoUmdfReceiveBootstrapTcp(MarcoUmdfRadioEngine *r,
    const MarcoAwdlRxEvent *frame, uint64_t now100ns)
{
    MarcoUmdfPeerProof *p = &r->discoveryTx.proof;
    MarcoTcpProof *t = &p->tcp;
    MarcoTcpObservation seg;
    MarcoPortSelection selection = MarcoUmdfPortSelected(r->lease, r->runtime.generation, p->peer, now100ns);
    if (MarcoSelectedTcp(&selection, 1, frame->body, frame->length)) {
        MarcoOutboundProof *o = &p->outbound;
        if (MarcoPortAllowsSelected(&selection, r->filter.local, p->peer, 1, frame->body, frame->length) &&
            MarcoOutboundCapture(o, selection.id, frame->body, frame->length, frame->gp2Microseconds, now100ns) &&
            o->reported) {
            o->delivered = (uint8_t)MarcoUmdfPortDeliverSelected(r->lease, r->runtime.generation, p->peer,
                o->selection, o->reply, o->replyBytes, now100ns);
            return 1;
        }
        return 0;
    }
    if (!MarcoReadScopedTcp(r->filter.local, p->peer, 1, frame->body, frame->length, &seg)) return 0;
    if (MarcoTcpRememberSyn(t, &seg, now100ns)) {
        MarcoUmdfExtendDiscoveryGrace(p, now100ns);
        return MarcoUmdfPortReceive(r->lease, r->runtime.generation, p->peer,
            frame->body, frame->length, now100ns);
    }
    if (MarcoTcpRememberFinal(t, &seg, frame->gp2Microseconds, now100ns, frame->body, frame->length)) {
        MarcoUmdfBindProvenPeer(r, now100ns);
        return p->bound != 0;
    }
    return 0;
}

static inline int MarcoUmdfRadioPeerReceive(MarcoUmdfRadioEngine *r,
    const MarcoAwdlRxEvent *frame, uint64_t now100ns)
{
    MarcoUmdfPeerProof *p = &r->discoveryTx.proof;
    if (!frame || frame->kind != MarcoAwdlRxIpv6 || !frame->body || frame->length < 40u ||
        frame->length > MarcoPortMtu) return 0;
    if (r->multiPeerMode) {
        static const uint8_t zero16[16] = { 0 };
        MarcoUmdfPeerTableEntry *pe;
        int isDadNs = (memcmp(frame->body + 8u, zero16, 16u) == 0 && frame->length >= 64u &&
            frame->body[6] == 58u && frame->body[40] == 135u);
        if (!MarcoUmdfEnsureMultiPeerPortOpen(r, now100ns)) return 0;
        if (!isDadNs && !MarcoAwdlTxEndpoint(frame->body + 8u, frame->source)) return 0;
        if (frame->body[24] != 0xffu && memcmp(frame->destination, r->filter.local, 6u) != 0)
            return 0;
        MarcoUmdfRecordDiagIpPacket(r, now100ns, 0u, frame->source, frame->body, frame->length, 0u);
        pe = MarcoUmdfFindOrCreatePeerEntry(r, frame->source);
        if (pe) {
            MarcoUmdfSatInc(&pe->rxIpv6);
            pe->state.lastActive100ns = now100ns;
            pe->state.channel = frame->channel;
            if ((frame->body[6] == 6u && frame->length >= 60u &&
                 MarcoIsReceiverPort(MarcoPortBe16(frame->body + 42u))) ||
                (frame->body[6] == 17u && frame->length > 48u &&
                 MarcoPortBe16(frame->body + 42u) == 5353u &&
                 MarcoIsPeerShareSheetMdnsQuery(frame->body + 48u, frame->length - 48u))) {
                pe->lastData100ns = now100ns;
                if (pe->probeCount < 2u && pe->nextProbe100ns > now100ns)
                    pe->nextProbe100ns = now100ns;
                MarcoUmdfSyncPrimaryPeer(r, now100ns);
            }
            if (frame->body[6] == 6u && frame->length >= 60u &&
                MarcoIsReceiverPort(MarcoPortBe16(frame->body + 42u))) {
                pe->lastTcp100ns = now100ns;
                MarcoUmdfSatInc(&pe->rxTcpSegments);
                if (!pe->tcpCounted && (frame->body[53] & 0x10u) != 0u &&
                    (frame->body[53] & 0x06u) == 0u) {
                    pe->tcpCounted = 1u;
                    MarcoUmdfSatInc(&r->runtime.tcpHandshakes);
                }
            }
        }
        if (MarcoNeighborMessage(r->filter.local, frame->source, frame->body, frame->length, 0)) {
            uint8_t naIp[MarcoNeighborProbeBytes];
            MarcoMakeNeighborAnswer(r->filter.local, frame->source, naIp);
            if (MarcoUmdfPortQueueOutbound(r->lease, r->runtime.generation, p->peer,
                    naIp, sizeof(naIp), now100ns)) {
                MarcoUmdfSatInc(&r->airDiag.autoNaQueuedTotal);
            }
            (void)MarcoUmdfPortReceive(r->lease, r->runtime.generation, p->peer,
                frame->body, frame->length, now100ns);
            MarcoUmdfRefreshAirDiagSummary(r);
            return 1;
        }
        if (MarcoIsNeighborEchoReply(r->filter.local, frame->source, MarcoNeighborEchoId,
                frame->body, frame->length)) {
            MarcoUmdfSatInc(&r->runtime.solicitedAnswers);
            MarcoUmdfRefreshAirDiagSummary(r);
            return 1;
        }
        if (MarcoNeighborMessage(r->filter.local, frame->source, frame->body, frame->length, 1)) {
            MarcoUmdfSatInc(&r->runtime.solicitedAnswers);
        }
        MarcoUmdfRefreshAirDiagSummary(r);
        return MarcoUmdfPortReceive(r->lease, r->runtime.generation, p->peer,
            frame->body, frame->length, now100ns);
    }
    if (!MarcoUmdfTrackPeerOwner(r, now100ns) ||
        memcmp(frame->source, p->peer, 6) || memcmp(r->filter.peer, p->peer, 6) ||
        r->heardPeer.generation != r->runtime.generation) return 0;

    if (p->open && MarcoNeighborMessage(r->filter.local, p->peer, frame->body, frame->length, 0)) {
        p->answerUntil = now100ns + UINT64_C(22000000);
        return 1;
    }
    if (!p->bound && p->until > now100ns && MarcoUmdfCurrentOwner(r, now100ns) &&
        frame->gp2Microseconds != p->probeFloorGp2 &&
        frame->gp2Microseconds - p->probeFloorGp2 < UINT32_C(0x80000000) &&
        !memcmp(frame->destination, r->filter.local, 6) &&
        MarcoNeighborMessage(r->filter.local, p->peer, frame->body, frame->length, 1)) {
        if (!p->answered) MarcoUmdfSatInc(&r->runtime.solicitedAnswers);
        p->answered = 1;
        MarcoUmdfBindProvenPeer(r, now100ns);
        return 1;
    }
    if (p->open && !p->bound && frame->body[6] == 6u) {
        if (!memcmp(frame->destination, r->filter.local, 6))
            return MarcoUmdfReceiveBootstrapTcp(r, frame, now100ns);
        return 0;
    }
    if (p->open) {
        if (!p->tcpProven &&
            ((frame->body[6] == 6u && !memcmp(frame->destination, r->filter.local, 6) &&
              MarcoPortAllows(r->filter.local, p->peer, 1, frame->body, frame->length)) ||
             (frame->body[6] == 17u && frame->length > 48u &&
              MarcoPortBe16(frame->body + 42u) == 5353u &&
              MarcoIsPeerShareSheetMdnsQuery(frame->body + 48u, frame->length - 48u)))) {
            MarcoUmdfExtendDiscoveryGrace(p, now100ns);
            MarcoUmdfClearPeerFromCooldown(&r->discoveryTx, p->peer);
        }
        if (MarcoUmdfPortReceive(r->lease, r->runtime.generation, p->peer,
                frame->body, frame->length, now100ns)) {
            if (p->bound && frame->body[6] == 6u && !memcmp(frame->destination, r->filter.local, 6)) {
                p->tcpProven = 1;
                MarcoUmdfClearPeerFromCooldown(&r->discoveryTx, p->peer);
            }
            return 1;
        }
    }
    return 0;
}

static inline size_t MarcoUmdfUpgradeOutboundNeighborProbe(const uint8_t localMac[6],
    uint8_t ip[1500], size_t bytes)
{
    uint16_t sum;
    if (!localMac || !ip || bytes != 64u || ip[6] != 58u || ip[7] != 255u ||
        ip[40] != 135u || ip[41] != 0u) {
        return bytes;
    }
    /* Wintun is an L3 TUN device (PhysicalAddressLength == 0), so Windows tcpip.sys
     * emits 64-byte Neighbor Solicitations without SLLA. RFC 4861 §7.1.1 requires
     * multicast NS to carry SLLA or XNU nd6_ns_input discards it; append our MAC. */
    ip[4] = 0u;
    ip[5] = 32u;
    ip[42] = 0u;
    ip[43] = 0u;
    ip[64] = 1u;
    ip[65] = 1u;
    memcpy(ip + 66u, localMac, 6u);
    sum = MarcoTransportSum(ip, MarcoNeighborProbeBytes);
    ip[42] = (uint8_t)(sum >> 8);
    ip[43] = (uint8_t)sum;
    return MarcoNeighborProbeBytes;
}

static inline size_t MarcoUmdfPortPeekReadyWindow(const MarcoUmdfRadioEngine *r,
    MarcoUmdfDiscoveryLease *l, uint64_t gen, const uint8_t peer[6],
    int allowUnicast, int allowGroup, uint8_t *ip, size_t capacity,
    uint64_t *ticket, uint64_t *outEnd100ns, uint64_t now100ns)
{
    size_t bytes = 0u;
    *ticket = 0u;
    if (outEnd100ns) *outEnd100ns = 0u;
    if (!r || !l || (!allowUnicast && !allowGroup) || now100ns == UINT64_MAX) return 0u;
    MarcoUmdfLeaseLock(l);
    if (MarcoUmdfPortPeerMatchesLocked(l, gen, peer, now100ns)) {
        MarcoPeerPort *port = &l->port;
        unsigned i;
        (void)MarcoPortCurrentFront(port, &port->tx, now100ns);
        if (allowUnicast) {
            for (i = 0u; i < port->tx.count; ++i) {
                MarcoPortPacket *cell = &port->tx.cells[(port->tx.first + i) % MarcoPortDepth];
                uint8_t destMac[6] = { 0 };
                uint64_t winEnd, airtime;
                if (!MarcoPortPacketAlive(cell, now100ns) ||
                    (cell->selectionId && cell->selectionId != port->selection.id) ||
                    cell->ip[24] == 0xffu || cell->size > capacity) {
                    continue;
                }
                if (!MarcoPortExtractEui64Mac(cell->ip + 24u, destMac)) continue;
                winEnd = MarcoUmdfUnicastWindowUntilForPeer(r, destMac, now100ns);
                size_t wireBytes = (cell->size == 64u && cell->ip[6] == 58u && cell->ip[40] == 135u)
                    ? (size_t)MarcoNeighborProbeBytes : (size_t)cell->size;
                airtime = MarcoMinimumExchange100ns(wireBytes, 0);
                if (winEnd <= now100ns || winEnd - now100ns <= airtime) continue;
                bytes = cell->size;
                memcpy(ip, cell->ip, bytes);
                *ticket = cell->ticket;
                if (outEnd100ns) *outEnd100ns = winEnd;
                break;
            }
        }
        if (!bytes && allowGroup) {
            uint64_t groupEnd = MarcoUmdfPeerWindowUntil(r, now100ns, 1);
            for (i = 0u; groupEnd > now100ns && i < port->tx.count; ++i) {
                MarcoPortPacket *cell = &port->tx.cells[(port->tx.first + i) % MarcoPortDepth];
                size_t wireBytes;
                uint64_t airtime;
                if (!MarcoPortPacketAlive(cell, now100ns) ||
                    (cell->selectionId && cell->selectionId != port->selection.id) ||
                    cell->ip[24] != 0xffu || cell->size > capacity) {
                    continue;
                }
                wireBytes = (cell->size == 64u && cell->ip[6] == 58u && cell->ip[40] == 135u)
                    ? (size_t)MarcoNeighborProbeBytes : (size_t)cell->size;
                airtime = MarcoMinimumExchange100ns(wireBytes, 1);
                if (groupEnd - now100ns <= airtime) continue;
                bytes = cell->size;
                memcpy(ip, cell->ip, bytes);
                *ticket = cell->ticket;
                if (outEnd100ns) *outEnd100ns = groupEnd;
                break;
            }
        }
    }
    MarcoUmdfLeaseUnlock(l);
    return bytes;
}

static inline int32_t MarcoUmdfRadioPeerService(void *io, const MarcoUmdfBootIoOps *ops,
    MarcoUmdfRadioEngine *r, uint32_t pendingIrqMask, uint64_t leaseUntil100ns, uint64_t tick100ns)
{
    MarcoUmdfDiscoveryRadioTx *tx = &r->discoveryTx;
    MarcoUmdfPeerProof *p = &tx->proof;
    uint8_t ip[1500];
    uint64_t ticket = 0, end = 0, airtime;
    int group, winGroup;
    size_t bytes;
    int32_t status;
    MarcoUmdfFramePurpose purpose;
    MarcoPortSelection selection;
    MarcoTcpObservation seg = { 0 };

    if (r->multiPeerMode) {
        int canUnicast, canGroup;
        if (tx->pendingTx || !MarcoUmdfEnsureMultiPeerPortOpen(r, tick100ns))
            return MARCO_STATUS_SUCCESS;
        if (tx->unicastRetries && tick100ns < tx->retryNotBefore100ns)
            return MARCO_STATUS_SUCCESS;
        selection = MarcoUmdfPortSelected(r->lease, r->runtime.generation, p->peer, tick100ns);
        canUnicast = MarcoUmdfCanAttemptMultiPeerUnicast(r);
        canGroup = MarcoUmdfPeerWindowUntil(r, tick100ns, 1) > tick100ns;
        bytes = (p->open && (canUnicast || canGroup))
            ? MarcoUmdfPortPeekReadyWindow(r, r->lease, r->runtime.generation, p->peer,
                canUnicast, canGroup, ip, sizeof(ip), &ticket, &end, tick100ns)
            : 0u;
        if (!bytes || !ticket) {
            MarcoUmdfPeerTableEntry *probePeer;
            uint64_t probeEnd = 0u;
            if (!p->open || !canUnicast || tx->unicastRetries != 0u)
                return MARCO_STATUS_SUCCESS;
            probePeer = MarcoUmdfPickMultiPeerProbeTarget(r, tick100ns, &probeEnd);
            if (!probePeer) return MARCO_STATUS_SUCCESS;
            if ((probePeer->echoToggle & 1u) == 0u) {
                MarcoMakeNeighborEchoRequest(r->filter.local, probePeer->mac,
                    MarcoNeighborEchoId, (uint16_t)(probePeer->probeCount + 1u), ip);
                bytes = MarcoNeighborEchoBytes;
            } else {
                MarcoMakeNeighborProbe(r->filter.local, probePeer->mac, ip);
                bytes = MarcoNeighborProbeBytes;
            }
            end = probeEnd < leaseUntil100ns ? probeEnd : leaseUntil100ns;
            airtime = MarcoMinimumExchange100ns(bytes, 0);
            if (end <= tick100ns || end - tick100ns <= airtime) return MARCO_STATUS_SUCCESS;
            end -= airtime;
            if (end > tick100ns + 20480u) end = tick100ns + 20480u;
            if (end / 10u <= tick100ns / 10u) return MARCO_STATUS_SUCCESS;
            if (!MarcoListenerIpv6Retry(&tx->grant, &tx->radio, &selection, p->peer, ip, bytes,
                    tx->frameSequence, tx->dataSequence, r->phy.confirmed, r->phy.operatingClass,
                    tick100ns / 10u, end / 10u, 0, 0, &tx->prepared)) {
                r->diag.faultStage = MarcoUmdfFaultStagePeerSubmit;
                r->diag.faultReason = MarcoUmdfFaultReasonPrepareOrSubmitError;
                return MARCO_STATUS_DEVICE_PROTOCOL_ERROR;
            }
            MarcoUmdfStagePendingIpDiag(tx, tx->prepared.command + 36u, ip, bytes);
            status = MarcoUmdfPublishListener(io, ops, r, pendingIrqMask, MarcoUmdfSendProbe, 0u, tick100ns, end);
            if (status == MARCO_STATUS_RETRY) return MARCO_STATUS_SUCCESS;
            if (status != 0) {
                r->diag.faultStage = MarcoUmdfFaultStagePeerSubmit;
                r->diag.faultReason = MarcoUmdfFaultReasonPrepareOrSubmitError;
                return status;
            }
            tx->frameSequence = (uint16_t)((tx->frameSequence + 1u) & 0xfffu);
            ++tx->dataSequence;
            probePeer->echoToggle ^= 1u;
            if (probePeer->probeCount != UINT16_MAX) ++probePeer->probeCount;
            probePeer->nextProbe100ns = tick100ns +
                (probePeer->probeCount < 2u ? UINT64_C(8000000) : UINT64_C(25000000));
            return MARCO_STATUS_SUCCESS;
        }
        bytes = MarcoUmdfUpgradeOutboundNeighborProbe(r->filter.local, ip, bytes);
        if (!MarcoPortAllowsSelected(&selection, r->filter.local, p->peer, 0, ip, bytes)) {
            MarcoUmdfPortConsume(r->lease, ticket);
            if (tx->pendingTicket == ticket) {
                tx->pendingTicket = 0u;
                tx->unicastRetries = 0u;
                tx->retryNotBefore100ns = 0u;
            }
            return MARCO_STATUS_SUCCESS;
        }
        group = ip[24] == 0xffu ? 1 : 0;
        purpose = group ? MarcoUmdfSendGroup : MarcoUmdfSendUnicast;
        if (end > leaseUntil100ns) end = leaseUntil100ns;
        airtime = MarcoMinimumExchange100ns(bytes, group);
        if (end <= tick100ns || end - tick100ns <= airtime) return MARCO_STATUS_SUCCESS;
        end -= airtime;
        if (end > tick100ns + 20480u) end = tick100ns + 20480u;
        if (end / 10u <= tick100ns / 10u) return MARCO_STATUS_SUCCESS;
        if (!group && tx->pendingTicket != ticket) {
            tx->pendingTicket = ticket;
            tx->unicastRetries = 0u;
            tx->retryNotBefore100ns = 0u;
        }
        if (!MarcoListenerIpv6Retry(&tx->grant, &tx->radio, &selection, p->peer, ip, bytes,
                tx->frameSequence, tx->dataSequence, r->phy.confirmed, r->phy.operatingClass,
                tick100ns / 10u, end / 10u, 0, (!group && tx->unicastRetries > 0u) ? 1 : 0,
                &tx->prepared)) {
            r->diag.faultStage = MarcoUmdfFaultStagePeerSubmit;
            r->diag.faultReason = MarcoUmdfFaultReasonPrepareOrSubmitError;
            return MARCO_STATUS_DEVICE_PROTOCOL_ERROR;
        }
        MarcoUmdfStagePendingIpDiag(tx, tx->prepared.command + 36u, ip, bytes);
        if (!group && bytes >= 60u && ip[6] == 6u) {
            MarcoUmdfPeerTableEntry *peOut = MarcoUmdfFindPeerEntry(r, tx->pendingDestMac);
            if (peOut) {
                peOut->lastTcp100ns = tick100ns;
                peOut->lastData100ns = tick100ns;
            }
        }
        status = MarcoUmdfPublishListener(io, ops, r, pendingIrqMask, purpose, ticket, tick100ns, end);
        if (status == MARCO_STATUS_RETRY) return MARCO_STATUS_SUCCESS;
        if (status != 0) {
            r->diag.faultStage = MarcoUmdfFaultStagePeerSubmit;
            r->diag.faultReason = MarcoUmdfFaultReasonPrepareOrSubmitError;
            return status;
        }
        if (group || tx->unicastRetries == 0u) {
            tx->frameSequence = (uint16_t)((tx->frameSequence + 1u) & 0xfffu);
            ++tx->dataSequence;
        }
        if (group) {
            MarcoUmdfRecordDiagIpPacket(r, tick100ns, 1u, tx->pendingDestMac, ip, bytes, 0u);
            MarcoUmdfPortConsume(r->lease, ticket);
            if (tx->pendingTicket == ticket) {
                tx->pendingTicket = 0u;
                tx->unicastRetries = 0u;
                tx->retryNotBefore100ns = 0u;
            }
        }
        return MARCO_STATUS_SUCCESS;
    }

    if (tx->pendingTx || !MarcoUmdfTrackPeerOwner(r, tick100ns))
        return MARCO_STATUS_SUCCESS;
    selection = MarcoUmdfPortSelected(r->lease, r->runtime.generation, p->peer, tick100ns);
    if (p->open && p->answerUntil > tick100ns && tick100ns >= p->nextAnswer) {
        bytes = MarcoNeighborProbeBytes;
        purpose = MarcoUmdfSendNeighborAnswer;
        MarcoMakeNeighborAnswer(r->filter.local, p->peer, ip);
    } else {
        int canUnicast = MarcoUmdfPeerWindowUntil(r, tick100ns, 0) > tick100ns;
        int canGroup = MarcoUmdfPeerWindowUntil(r, tick100ns, 1) > tick100ns;
        bytes = (p->open && (canUnicast || canGroup))
            ? MarcoUmdfPortPeekWindow(r->lease, r->runtime.generation, p->peer,
                canUnicast, canGroup, ip, sizeof(ip), &ticket, tick100ns)
            : 0u;
        if (bytes && ticket) {
            purpose = ip[24] == 0xffu ? MarcoUmdfSendGroup : MarcoUmdfSendUnicast;
            if (!MarcoPortAllowsSelected(&selection, r->filter.local, p->peer, 0, ip, bytes)) {
                MarcoUmdfPortConsume(r->lease, ticket);
                return MARCO_STATUS_SUCCESS;
            }
            if (!p->bound && MarcoSelectedTcp(&selection, 0, ip, bytes)) {
                if (MarcoOutboundSegment(ip, bytes, 2u)) purpose = MarcoUmdfSendSelectedSyn;
                else if (MarcoOutboundFinal(&p->outbound, selection.id, ip, bytes, tick100ns))
                    purpose = MarcoUmdfSendSelectedAck;
                else {
                    MarcoUmdfPortConsume(r->lease, ticket);
                    return MARCO_STATUS_SUCCESS;
                }
            } else if (!p->bound && ip[6] == 6u) {
                if (!MarcoReadScopedTcp(r->filter.local, p->peer, 0, ip, bytes, &seg) ||
                    !MarcoTcpMatchesSynAck(&p->tcp, &seg, tick100ns)) {
                    MarcoUmdfPortConsume(r->lease, ticket);
                    return MARCO_STATUS_SUCCESS;
                }
                purpose = MarcoUmdfSendSynAck;
            }
        } else if (p->bound) {
            return MARCO_STATUS_SUCCESS;
        } else {
            if (tick100ns < p->nextProbe) return MARCO_STATUS_SUCCESS;
            bytes = MarcoNeighborProbeBytes;
            if (p->tryGroup && tick100ns - p->nextProbe < (uint64_t)MarcoPeerCycleUs * 10u) {
                int probeWinGroup = MarcoSingleChannelPolicy(&r->policy.active) ? 0 : 1;
                if (!MarcoUmdfPeerWindowUntil(r, tick100ns, probeWinGroup)) return MARCO_STATUS_SUCCESS;
                purpose = MarcoUmdfSendGroupProbe;
                MarcoMakeGroupProbe(r->filter.local, p->peer, ip);
            } else {
                purpose = MarcoUmdfSendProbe;
                MarcoMakeNeighborProbe(r->filter.local, p->peer, ip);
            }
        }
    }

    group = (purpose == MarcoUmdfSendGroup || purpose == MarcoUmdfSendGroupProbe);
    winGroup = (purpose == MarcoUmdfSendGroupProbe && MarcoSingleChannelPolicy(&r->policy.active)) ? 0 : group;
    end = MarcoUmdfPeerWindowUntil(r, tick100ns, winGroup);
    if (end > leaseUntil100ns) end = leaseUntil100ns;
    airtime = MarcoMinimumExchange100ns(bytes, group);
    if (end <= tick100ns || end - tick100ns <= airtime) return MARCO_STATUS_SUCCESS;
    end -= airtime;
    if (end > tick100ns + 20480u) end = tick100ns + 20480u;
    if (end / 10u <= tick100ns / 10u) return MARCO_STATUS_SUCCESS;

    if (!MarcoListenerIpv6(&tx->grant, &tx->radio, &selection, p->peer, ip, bytes,
            tx->frameSequence, tx->dataSequence, r->phy.confirmed, r->phy.operatingClass,
            tick100ns / 10u, end / 10u, &tx->prepared)) {
        r->diag.faultStage = MarcoUmdfFaultStagePeerSubmit;
        r->diag.faultReason = MarcoUmdfFaultReasonPrepareOrSubmitError;
        return MARCO_STATUS_DEVICE_PROTOCOL_ERROR;
    }

    status = MarcoUmdfPublishListener(io, ops, r, pendingIrqMask, purpose, ticket, tick100ns, end);
    if (status == MARCO_STATUS_RETRY) return MARCO_STATUS_SUCCESS;
    if (status != 0) {
        r->diag.faultStage = MarcoUmdfFaultStagePeerSubmit;
        r->diag.faultReason = MarcoUmdfFaultReasonPrepareOrSubmitError;
        return status;
    }

    tx->frameSequence = (uint16_t)((tx->frameSequence + 1u) & 0xfffu);
    ++tx->dataSequence;

    if (purpose == MarcoUmdfSendProbe) {
        uint64_t sampledAt = 0;
        p->tryGroup = 1;
        p->until = 0;
        if (MarcoUmdfSampleClock(io, ops, &p->probeFloorGp2, &sampledAt) == 0 &&
            sampledAt >= tick100ns && sampledAt - tick100ns < 5000000u)
            p->until = tick100ns + 25000000u;
        p->nextProbe = tick100ns + 12000000u;
        p->answered = p->reported = 0;
    } else if (purpose == MarcoUmdfSendGroupProbe) {
        p->tryGroup = 0;
        if (!(p->reported && p->until > tick100ns)) {
            p->until = 0;
            p->reported = p->answered = 0;
        }
        p->nextProbe = tick100ns + 12000000u;
    } else if (purpose == MarcoUmdfSendNeighborAnswer) {
        p->nextAnswer = tick100ns + 500000u;
        p->answerUntil = 0;
    } else {
        if (purpose == MarcoUmdfSendSelectedSyn) {
            uint64_t sampledAt = 0;
            uint32_t gp2 = 0;
            memset(&p->outbound, 0, sizeof(p->outbound));
            if (MarcoUmdfSampleClock(io, ops, &gp2, &sampledAt) == 0 && sampledAt >= tick100ns)
                MarcoOutboundPostSyn(&p->outbound, selection.id, ip, gp2, sampledAt);
        }
        if (purpose == MarcoUmdfSendSynAck) {
            uint64_t sampledAt = 0;
            uint32_t gp2 = 0;
            p->tcp.posted = p->tcp.reported = 0;
            p->tcp.finalBytes = 0;
            if (MarcoUmdfSampleClock(io, ops, &gp2, &sampledAt) == 0 && sampledAt >= tick100ns)
                (void)MarcoTcpSetPosted(&p->tcp, &seg, gp2, sampledAt);
        }
        MarcoUmdfPortConsume(r->lease, ticket);
    }
    return MARCO_STATUS_SUCCESS;
}

static inline int32_t MarcoUmdfDiscoveryRadioService(void *io, const MarcoUmdfBootIoOps *ops,
    MarcoUmdfRadioEngine *r, uint32_t pendingIrqMask, uint64_t leaseUntil100ns)
{
    MarcoUmdfDiscoveryRadioTx *tx = &r->discoveryTx;
    MarcoUmdfRuntimeObservation *obs = &r->runtime;
    uint8_t frame[MarcoLocalActionMax];
    uint64_t tick100ns = MarcoUmdfNow100ns(io, ops), nowUs, untilUs, leftUs;
    size_t bytes;
    int mif, reserveListen;
    uint8_t alternate, alternateOp;
    int32_t status;

    if (tick100ns == UINT64_MAX) return MARCO_STATUS_UNSUCCESSFUL;
    nowUs = tick100ns / 10u;
    if (tx->pendingTx) {
        if (tx->completionDeadline != 0u && tick100ns >= tx->completionDeadline) {
            r->diag.faultStage = MarcoUmdfFaultStageTxCompletion;
            r->diag.faultReason = MarcoUmdfFaultReasonTxCompletionTimeout;
            r->diag.queueNumber = tx->grant.queue;
            r->diag.queueWritePtr = tx->grant.pointer;
            return MARCO_STATUS_IO_TIMEOUT;
        }
        return MARCO_STATUS_SUCCESS;
    }

    if (!tx->qualified || leaseUntil100ns <= tick100ns || !r->activePolicy ||
        r->mac.phase != MarcoMacListening || r->mac.waiting || obs->powerState != 2u ||
        obs->platformStatus != 0 || obs->phase != MarcoUmdfRtListening ||
        tx->radio.generation != obs->generation || r->mac.generation != obs->generation ||
        !MarcoAwdlPhyCanUseClass(&r->phy, &r->policy.active, r->mac.channel, r->mac.operatingClass)) {
        obs->discoveryState = 0u;
        tx->clockStarted = 0;
        return MARCO_STATUS_SUCCESS;
    }

    obs->discoveryState = 1u;
    if (tx->grant.stage != 4u) return MARCO_STATUS_SUCCESS;
    obs->discoveryState = 2u;

    if (!tx->clockStarted) {
        tx->homeMifs = 0;
        tx->pendingHomeMif = 0;
        tx->epochUs = tx->nextMifUs = nowUs;
        tx->nextPsfUs = nowUs + 110u * 1024u;
        tx->clockStarted = 1;
    }
    if (r->multiPeerMode) (void)MarcoUmdfEnsureMultiPeerPortOpen(r, tick100ns);
    reserveListen = !r->multiPeerMode && !r->heardPeer.generation &&
        MarcoListenGeometry(&r->policy.active, r->homeChannel, r->homeClass, 0, &alternate, &alternateOp) != 0;
    if (!r->multiPeerMode && !r->heardPeer.generation && ((r->homeChannel &&
            (r->mac.channel != r->homeChannel || r->mac.operatingClass != r->homeClass)) ||
         (reserveListen && ((nowUs - tx->epochUs) / MarcoPeerSlotUs) % 16u == 15u)))
        return MARCO_STATUS_SUCCESS;

    if (MarcoUmdfHasActivePeerPort(r) &&
        (MarcoUmdfCanAttemptMultiPeerUnicast(r) ||
         MarcoUmdfPeerWindowUntil(r, tick100ns, 0) > tick100ns ||
         MarcoUmdfPeerWindowUntil(r, tick100ns, 1) > tick100ns)) {
        status = MarcoUmdfRadioPeerService(io, ops, r, pendingIrqMask, leaseUntil100ns, tick100ns);
        if (status != 0 || tx->pendingTx) return status;
    }

    mif = tx->nextMifUs <= tx->nextPsfUs;
    if (nowUs < (mif ? tx->nextMifUs : tx->nextPsfUs))
        return MarcoUmdfRadioPeerService(io, ops, r, pendingIrqMask, leaseUntil100ns, tick100ns);

    leftUs = 65536u - (nowUs - tx->epochUs) % 65536u;
    if (r->heardPeer.schedule.directMaster) {
        unsigned slot, remaining;
        unsigned maxCycles = (r->multiPeerMode ||
            (MarcoSingleChannelPolicy(&r->policy.active) && MarcoUmdfHasActivePeerPort(r)))
            ? (unsigned)MarcoPeerActiveCycles : 1u;
        uint16_t aw;
        uint64_t end100ns;
        if (!MarcoHeardScheduleActive(&r->heardPeer, obs->generation, tick100ns, maxCycles) ||
            !MarcoHeardPositionMulti(&r->heardPeer.schedule,
                (uint32_t)((tick100ns - r->heardPeer.seen100ns) / 10u), maxCycles, &slot, &remaining, &aw) ||
            (!MarcoSingleChannelPolicy(&r->policy.active) &&
             (r->heardPeer.schedule.channels[slot] != r->mac.channel ||
              r->heardPeer.schedule.classes[slot] != r->mac.operatingClass)))
            return MarcoUmdfRadioPeerService(io, ops, r, pendingIrqMask, leaseUntil100ns, tick100ns);
        leftUs = remaining;
        end100ns = r->heardPeer.seen100ns + 10u * (uint64_t)maxCycles * (uint64_t)MarcoPeerCycleUs;
        if (leftUs > (end100ns - tick100ns) / 10u) leftUs = (end100ns - tick100ns) / 10u;
        if (!leftUs) return MARCO_STATUS_SUCCESS;
    }

    untilUs = nowUs + (leftUs < 2048u ? leftUs : 2048u);
    if (untilUs * 10u > leaseUntil100ns) return MARCO_STATUS_SUCCESS;

    {
        const uint8_t *announcePeerMac = r->multiPeerMode ? r->primaryPeerMac : r->filter.peer;
        bytes = MarcoScheduledActionCountry(frame, tx->radio.local, r->mac.channel, r->mac.operatingClass,
            tx->frameSequence, tx->epochUs, nowUs, mif,
            r->heardPeer.schedule.directMaster ? &r->heardPeer : NULL,
            announcePeerMac, &r->policy.active, tick100ns, reserveListen, 1, r->appliedCountryRaw);
        if (!bytes || !MarcoDiscoveryPrepare(&tx->grant, &tx->radio, &r->phy, &r->policy.active,
                r->mac.channel, r->mac.operatingClass, nowUs, untilUs, announcePeerMac,
                frame, bytes, &tx->prepared)) {
            r->diag.faultStage = MarcoUmdfFaultStageDiscoverySubmit;
            r->diag.faultReason = MarcoUmdfFaultReasonPrepareOrSubmitError;
            return MARCO_STATUS_DEVICE_PROTOCOL_ERROR;
        }
    }

    status = MarcoUmdfPublishListener(io, ops, r, pendingIrqMask,
        MarcoUmdfSendAnnouncement, 0, tick100ns, untilUs * 10u);
    if (status == MARCO_STATUS_RETRY) return MARCO_STATUS_SUCCESS;
    if (status != 0) {
        r->diag.faultStage = MarcoUmdfFaultStageDiscoverySubmit;
        r->diag.faultReason = MarcoUmdfFaultReasonPrepareOrSubmitError;
        return status;
    }

    tx->pendingHomeMif = (uint8_t)(mif && !r->heardPeer.generation);
    tx->frameSequence = (uint16_t)((tx->frameSequence + 1u) & 0xfffu);
    if (mif) tx->nextMifUs = nowUs + leftUs + 32768u;
    else tx->nextPsfUs = nowUs + 110u * 1024u - (nowUs - tx->nextPsfUs) % (110u * 1024u);
    return MARCO_STATUS_SUCCESS;
}

static inline int MarcoUmdfCompletePeerData(MarcoUmdfRadioEngine *r,
    const uint8_t *packet, size_t n, uint64_t now100ns)
{
    MarcoUmdfDiscoveryRadioTx *tx = &r->discoveryTx;
    const MarcoDiscoveryGrant *g = &tx->grant;
    const uint8_t *v;
    int sent;
    if (!packet || n < 8u || packet[4] != 0x1cu || packet[5] > 1u) return 0;
    if (n != 56u || (MarcoAx101AliveLe32(packet) & 0x3fffu) != 52u ||
        (MarcoAx101AliveLe32(packet) & 0x3f0000u)) return -1;
    v = packet + 8u;
    if (MarcoAx101AliveLe16(v + 36u) != g->queue) return 0;
    if (v[0] != 1u || (v[33] >> 4) != g->stationId || v[34] != 8u ||
        MarcoAx101AliveLe16(v + 44u) != g->pointer) return -1;

    tx->pendingTx = 0;
    tx->completionDeadline = 0;
    MarcoUmdfSatInc(&r->runtime.dataReclaimed);
    sent = v[40] == 1u || v[40] == 2u;
    if (sent) {
        if (tx->pendingPurpose == MarcoUmdfSendGroup || tx->pendingPurpose == MarcoUmdfSendGroupProbe)
            MarcoUmdfSatInc(&r->runtime.groupReported);
        else
            MarcoUmdfSatInc(&r->runtime.unicastReported);
    }
    if (r->multiPeerMode && tx->pendingPurpose == MarcoUmdfSendProbe) {
        MarcoUmdfPeerTableEntry *pe = MarcoUmdfFindPeerEntry(r, tx->pendingDestMac);
        if (sent) {
            MarcoUmdfSatInc(&r->runtime.confirmedProbes);
            if (pe) MarcoUmdfSatInc(&pe->txUnicastAcked);
            MarcoUmdfRecordDiagIpPacket(r, now100ns, 2u, tx->pendingDestMac,
                tx->pendingIpHead, tx->pendingIpBytes, 0u);
        } else {
            if (pe) MarcoUmdfSatInc(&pe->txUnicastFailed);
            MarcoUmdfRecordDiagIpPacket(r, now100ns, 3u, tx->pendingDestMac,
                tx->pendingIpHead, tx->pendingIpBytes, 0u);
        }
        MarcoUmdfRefreshAirDiagSummary(r);
        tx->pendingPurpose = MarcoUmdfSendAnnouncement;
        return 1;
    }
    if (r->multiPeerMode && tx->pendingPurpose == MarcoUmdfSendUnicast && tx->pendingTicket != 0u) {
        MarcoUmdfPeerTableEntry *pe = MarcoUmdfFindPeerEntry(r, tx->pendingDestMac);
        if (sent) {
            if (pe) MarcoUmdfSatInc(&pe->txUnicastAcked);
            if (tx->pendingIpBytes >= 60u && tx->pendingIpHead[6] == 6u &&
                (tx->pendingIpHead[53] & 0x12u) == 0x12u) {
                MarcoUmdfSatInc(&r->runtime.tcpSynAckReported);
            }
            MarcoUmdfRecordDiagIpPacket(r, now100ns, 2u, tx->pendingDestMac,
                tx->pendingIpHead, tx->pendingIpBytes, tx->unicastRetries);
            MarcoUmdfPortConsume(r->lease, tx->pendingTicket);
            tx->pendingTicket = 0u;
            tx->unicastRetries = 0u;
            tx->retryNotBefore100ns = 0u;
        } else if (tx->unicastRetries < MarcoUmdfMaxUnicastRetries) {
            ++tx->unicastRetries;
            MarcoUmdfSatInc(&r->airDiag.unicastRetriesTotal);
            /* Fast 3 ms retries inside current AW, then 8 ms across dual-band peer slots (>170 ms span) */
            tx->retryNotBefore100ns = now100ns + (tx->unicastRetries <= 4u ? 30000u : 80000u);
        } else {
            if (pe) MarcoUmdfSatInc(&pe->txUnicastFailed);
            MarcoUmdfRecordDiagIpPacket(r, now100ns, 3u, tx->pendingDestMac,
                tx->pendingIpHead, tx->pendingIpBytes, tx->unicastRetries);
            MarcoUmdfPortConsume(r->lease, tx->pendingTicket);
            tx->pendingTicket = 0u;
            tx->unicastRetries = 0u;
            tx->retryNotBefore100ns = 0u;
        }
        MarcoUmdfRefreshAirDiagSummary(r);
        tx->pendingPurpose = MarcoUmdfSendAnnouncement;
        return 1;
    }
    if (tx->pendingPurpose == MarcoUmdfSendProbe) {
        if (tx->proof.until > now100ns && MarcoUmdfCurrentOwner(r, now100ns)) {
            tx->proof.reported = (uint8_t)sent;
            if (sent) {
                MarcoUmdfSatInc(&r->runtime.confirmedProbes);
                MarcoUmdfBindProvenPeer(r, now100ns);
            } else {
                tx->proof.until = now100ns;
            }
        }
    }
    if (tx->pendingPurpose == MarcoUmdfSendSynAck) {
        MarcoTcpProof *t = &tx->proof.tcp;
        if (MarcoUmdfCurrentOwner(r, now100ns) && MarcoTcpSetReported(t, sent, now100ns)) {
            MarcoUmdfSatInc(&r->runtime.tcpSynAckReported);
            MarcoUmdfBindProvenPeer(r, now100ns);
        }
    }
    if (tx->pendingPurpose == MarcoUmdfSendSelectedSyn || tx->pendingPurpose == MarcoUmdfSendSelectedAck) {
        MarcoUmdfPeerProof *p = &tx->proof;
        MarcoOutboundProof *o = &p->outbound;
        if (now100ns >= o->until || !MarcoUmdfCurrentOwner(r, now100ns) ||
            (!sent && tx->pendingPurpose == MarcoUmdfSendSelectedSyn)) {
            memset(o, 0, sizeof(*o));
        } else if (tx->pendingPurpose == MarcoUmdfSendSelectedSyn) {
            o->reported = 1;
            if (!o->delivered && o->replyBytes) {
                o->delivered = (uint8_t)MarcoUmdfPortDeliverSelected(r->lease, r->runtime.generation,
                    p->peer, o->selection, o->reply, o->replyBytes, now100ns);
            }
        } else if (sent && !p->bound &&
            MarcoUmdfPortProveSelected(r->lease, r->runtime.generation, p->peer, o->selection, now100ns)) {
            p->bound = 1;
            p->tcpProven = 1;
            MarcoUmdfClearPeerFromCooldown(&r->discoveryTx, p->peer);
            r->runtime.portBound = 1u;
            r->runtime.bootstrapActive = 0u;
            MarcoUmdfSatInc(&r->runtime.portBindings);
            MarcoUmdfSatInc(&r->runtime.tcpHandshakes);
        }
    }
    tx->pendingPurpose = MarcoUmdfSendAnnouncement;
    return 1;
}

static inline int MarcoUmdfDiscoveryRadioComplete(MarcoUmdfRadioEngine *r,
    const uint8_t *packet, size_t bytes, uint64_t now100ns)
{
    MarcoUmdfDiscoveryRadioTx *tx = &r->discoveryTx;
    int sent = 0, matched;
    if (!tx->pendingTx || tx->radio.generation != r->runtime.generation) return 0;
    if (tx->pendingPurpose != MarcoUmdfSendAnnouncement)
        return MarcoUmdfCompletePeerData(r, packet, bytes, now100ns);
    matched = MarcoLocalActionResult(packet, bytes, tx->grant.queue, tx->grant.stationId,
        tx->grant.pointer, &sent);
    if (matched == 1) {
        tx->pendingTx = 0;
        tx->completionDeadline = 0;
        MarcoUmdfSatInc(&r->runtime.discoveryReclaimed);
        if (sent) {
            MarcoUmdfSatInc(&r->runtime.discoverySuccessful);
            if (tx->pendingHomeMif && tx->homeMifs < 2u) ++tx->homeMifs;
        }
        tx->pendingHomeMif = 0;
        r->runtime.discoveryState = 2u;
    }
    return matched;
}

typedef struct {
    void *io;
    const MarcoUmdfBootIoOps *ops;
    MarcoUmdfRadioEngine *engine;
} MarcoUmdfPacketCtx;

static inline int MarcoUmdfFrameTime(void *io, const MarcoUmdfBootIoOps *ops,
    MarcoUmdfRadioEngine *r, uint32_t receivedGp2, uint64_t *when100ns)
{
    uint32_t age;
    if (!r->clockTried) {
        r->clockTried = 1;
        if (MarcoUmdfSampleClock(io, ops, &r->clockGp2, &r->clockStamp100ns) != 0)
            r->clockStamp100ns = 0;
    }
    age = r->clockGp2 - receivedGp2;
    if (!r->clockStamp100ns || age >= MarcoPeerCycleUs || r->clockStamp100ns < (uint64_t)age * 10u)
        return 0;
    *when100ns = r->clockStamp100ns - (uint64_t)age * 10u;
    return 1;
}

static inline MarcoUmdfFaultStage MarcoUmdfPendingCmdStage(const MarcoUmdfRadioEngine *r)
{
    if (r->power.waiting) return MarcoUmdfFaultStagePowerCmd;
    if (r->phy.waiting) return MarcoUmdfFaultStagePhyCmd;
    if (r->mac.waiting) return MarcoUmdfFaultStageMacCmd;
    if (r->discoveryTx.grant.stage == 1u) return MarcoUmdfFaultStageDiscoveryStaCfg;
    if (r->discoveryTx.grant.stage == 3u) return MarcoUmdfFaultStageDiscoveryQueueCfg;
    return MarcoUmdfFaultStageRxDrain;
}

static inline MarcoUmdfFaultReason MarcoUmdfMapDiscoveryReason(uint8_t discReason)
{
    switch (discReason) {
    case MarcoDiscDiagFwErrorNotif: return MarcoUmdfFaultReasonFwErrorNotif;
    case MarcoDiscDiagMalformedReply: return MarcoUmdfFaultReasonMalformedReply;
    case MarcoDiscDiagFwFlagsOrStatus: return MarcoUmdfFaultReasonFwFlagsOrStatus;
    case MarcoDiscDiagQueueOutOfRange: return MarcoUmdfFaultReasonQueueOutOfRange;
    case MarcoDiscDiagQueueInUse: return MarcoUmdfFaultReasonQueueInUse;
    default: return MarcoUmdfFaultReasonCommandRejected;
    }
}

static inline void MarcoUmdfRecordCmdDiag(MarcoUmdfRadioEngine *r,
    MarcoUmdfFaultStage stage, MarcoUmdfFaultReason reason,
    const uint8_t *packet, size_t bytes, const MarcoDiscoveryReplyDiag *discDiag)
{
    r->diag.faultStage = (uint32_t)stage;
    r->diag.faultReason = (uint32_t)reason;
    if (r->commandDeadline100ns != 0u) {
        r->diag.cmdGroup = r->pendingGroup;
        r->diag.cmdOpcode = r->pendingOp;
        r->diag.cmdSeq = r->pendingSeq;
    } else {
        r->diag.cmdGroup = 0u;
        r->diag.cmdOpcode = 0u;
        r->diag.cmdSeq = 0u;
        if (packet && bytes >= 16u && packet[4] == 2u && (packet[7] & 0x80u) != 0u) {
            r->diag.cmdOpcode = packet[12];
            r->diag.cmdSeq = packet[14];
        }
    }
    if (packet && bytes >= 8u) {
        uint32_t rawFlags = MarcoAx101AliveLe32(packet);
        uint32_t frameLen = rawFlags & 0x3fffu;
        r->faultWords[0] = rawFlags;
        r->faultWords[1] = MarcoAx101AliveLe32(packet + 4u);
        if (frameLen >= 4u && frameLen <= bytes - 4u)
            r->diag.replyPayloadBytes = (uint16_t)(frameLen - 4u);
        if (packet[4] == 0x17u && packet[5] == 5u) {
            if (bytes >= 10u) r->diag.queueNumber = MarcoAx101AliveLe16(packet + 8u);
            if (bytes >= 12u) r->diag.queueFlags = MarcoAx101AliveLe16(packet + 10u);
            if (bytes >= 14u) r->diag.queueWritePtr = MarcoAx101AliveLe16(packet + 12u);
            if (bytes >= 16u) r->diag.queueReserved = MarcoAx101AliveLe16(packet + 14u);
        }
    }
    if (discDiag && discDiag->grantStageBefore) {
        r->diag.grantStageBefore = discDiag->grantStageBefore;
        r->diag.replyPayloadBytes = discDiag->replyPayloadBytes;
        r->diag.queueNumber = discDiag->queueNumber;
        r->diag.queueFlags = discDiag->queueFlags;
        r->diag.queueWritePtr = discDiag->queueWritePtr;
        r->diag.queueReserved = discDiag->queueReserved;
    } else {
        r->diag.grantStageBefore = r->discoveryTx.grant.stage;
    }
}

static inline int MarcoUmdfMatchCommandDiag(MarcoUmdfRadioEngine *r, const MarcoAwdlPhyPolicy *p,
    const uint8_t *packet, size_t bytes, MarcoDiscoveryReplyDiag *discDiag)
{
    if (discDiag) memset(discDiag, 0, sizeof(*discDiag));
    if (r->power.waiting) return MarcoPowerCompleteRx(&r->power, r->runtime.generation, packet, bytes);
    if (r->phy.waiting) return MarcoAwdlPhyCompleteRx(&r->phy, p, packet, bytes);
    if (r->mac.waiting) return MarcoAwdlMacCompleteRx(&r->mac, r->runtime.generation, packet, bytes);
    return MarcoDiscoveryCompleteDiag(&r->discoveryTx.grant, &r->discoveryTx.radio, packet, bytes, discDiag);
}

static inline int MarcoUmdfMatchCommand(MarcoUmdfRadioEngine *r, const MarcoAwdlPhyPolicy *p,
    const uint8_t *packet, size_t bytes)
{
    return MarcoUmdfMatchCommandDiag(r, p, packet, bytes, NULL);
}

static inline void MarcoUmdfDeliverRxIpv6Frame(MarcoUmdfPacketCtx *ctx,
    const MarcoAwdlRxEvent *frame, uint64_t now100ns)
{
    MarcoUmdfRadioEngine *r = ctx->engine;
    MarcoUmdfRuntimeObservation *obs = &r->runtime;
    uint64_t airborne = 0;
    int hasAirTime;
    uint32_t gp2Delta;
    unsigned maxCycles;
    if (r->multiPeerMode) {
        if (r->mac.phase != MarcoMacListening || frame->channel != r->phy.confirmed)
            return;
        if (MarcoUmdfRadioPeerReceive(r, frame, now100ns)) {
            MarcoUmdfSatInc(&obs->awdlIpv6);
            if (MarcoUmdfFrameTime(ctx->io, ctx->ops, r, frame->gp2Microseconds, &airborne) &&
                r->heardPeer.generation && memcmp(frame->source, r->primaryPeerMac, 6u) == 0) {
                MarcoRefreshHeardPeerActivity(&r->heardPeer, obs->generation, airborne);
            }
        }
        return;
    }
    if (r->mac.phase != MarcoMacListening || !r->heardPeer.generation ||
        memcmp(frame->source, r->filter.peer, 6) != 0)
        return;
    gp2Delta = frame->gp2Microseconds - r->heardPeer.gp2;
    hasAirTime = MarcoUmdfFrameTime(ctx->io, ctx->ops, r, frame->gp2Microseconds, &airborne);
    maxCycles = (MarcoSingleChannelPolicy(&r->policy.active) && MarcoUmdfHasActivePeerPort(r))
        ? (unsigned)MarcoPeerActiveCycles : 1u;
    if (MarcoHeardScheduleActive(&r->heardPeer, obs->generation, now100ns, maxCycles)) {
        if (MarcoHeardSlotMatches(&r->heardPeer.schedule, gp2Delta,
                frame->channel, r->phy.operatingClass) ||
            (MarcoSingleChannelPolicy(&r->policy.active) &&
             frame->channel == r->phy.confirmed)) {
            MarcoUmdfSatInc(&obs->awdlIpv6);
            if (MarcoUmdfRadioPeerReceive(r, frame, now100ns) && hasAirTime)
                MarcoRefreshHeardPeerActivity(&r->heardPeer, obs->generation, airborne);
        }
    } else if (r->discoveryTx.proof.bound &&
        MarcoHeardPeerAlive(&r->heardPeer, obs->generation, now100ns, 1) &&
        frame->channel == r->phy.confirmed &&
        gp2Delta < (uint32_t)MarcoPeerMaxUnannouncedCycles * MarcoPeerCycleUs) {
        if (MarcoUmdfRadioPeerReceive(r, frame, now100ns)) {
            MarcoUmdfSatInc(&obs->awdlIpv6);
            if (hasAirTime)
                MarcoRefreshHeardPeerActivity(&r->heardPeer, obs->generation, airborne);
        }
    }
}

/* IEEE 802.11-2020 §10.3.2.14.3 duplicate detection for inbound unicast Data MPDUs:
 * monitor/sniffer RX does not hardware-ACK arbitrary unassociated peer MACs, so iOS
 * retransmits each unicast MPDU several times within ~2 ms with FC Retry=1 and the
 * identical 12-bit 802.11 Sequence Number. Deduplicating L2 retries prevents flooding
 * Wintun and tcpip.sys with 6x duplicate TCP segments and redundant DupACK storms. */
static inline int MarcoUmdfIsDuplicateUnicastMpdu(MarcoUmdfRadioEngine *r,
    const uint8_t srcMac[6], const uint8_t dstMac[6], uint16_t seq,
    int isL2Retry, uint64_t now100ns)
{
    MarcoUmdfPeerTableEntry *pe;
    if (!r || !srcMac || !dstMac || (dstMac[0] & 1u) != 0u ||
        memcmp(dstMac, r->filter.local, 6u) != 0) {
        return 0;
    }
    pe = MarcoUmdfFindOrCreatePeerEntry(r, srcMac);
    if (!pe) return 0;
    if (isL2Retry && pe->hasLastUnicastSeq && pe->lastUnicastSeq == seq &&
        now100ns >= pe->lastUnicastSeq100ns &&
        now100ns - pe->lastUnicastSeq100ns < UINT64_C(500000)) {
        pe->state.lastActive100ns = now100ns;
        return 1;
    }
    pe->hasLastUnicastSeq = 1u;
    pe->lastUnicastSeq = seq;
    pe->lastUnicastSeq100ns = now100ns;
    return 0;
}

static inline int32_t MarcoUmdfRuntimePacket(void *rawCtx, MarcoRuntimeEvent event,
    const uint8_t *packet, size_t bytes)
{
    MarcoUmdfPacketCtx *ctx = (MarcoUmdfPacketCtx *)rawCtx;
    MarcoUmdfRadioEngine *r = ctx->engine;
    MarcoUmdfRuntimeObservation *obs = &r->runtime;
    const MarcoAwdlPhyPolicy *p = r->activePolicy ? &r->policy.active : &r->policy.receive;
    uint64_t now100ns = MarcoUmdfNow100ns(ctx->io, ctx->ops);
    if (now100ns == UINT64_MAX) return MARCO_STATUS_UNSUCCESSFUL;

    MarcoUmdfSatInc(&obs->packets);
    if (MarcoPowerCtKill(packet, bytes)) {
        r->diag.faultStage = MarcoUmdfFaultStageRegOrRfKill;
        r->diag.faultReason = MarcoUmdfFaultReasonPoweredOffOrHwError;
        return MARCO_STATUS_DEVICE_POWERED_OFF;
    }

    switch (event) {
    case MarcoRtFirmwareError:
        MarcoUmdfRecordCmdDiag(r,
            r->commandDeadline100ns ? MarcoUmdfPendingCmdStage(r) : MarcoUmdfFaultStageRxDrain,
            MarcoUmdfFaultReasonFwErrorNotif, packet, bytes, NULL);
        return (int32_t)0xc0000284u;
    case MarcoRtRestart:
    case MarcoRtInvalid:
        MarcoUmdfRecordCmdDiag(r,
            r->commandDeadline100ns ? MarcoUmdfPendingCmdStage(r) : MarcoUmdfFaultStageRxDrain,
            event == MarcoRtRestart ? MarcoUmdfFaultReasonCommandRejected : MarcoUmdfFaultReasonMalformedReply,
            packet, bytes, NULL);
        return MARCO_STATUS_DEVICE_PROTOCOL_ERROR;
    case MarcoRtRegChange:
        MarcoUmdfSatInc(&obs->regulatoryChanges);
        if (r->txPolicy == MarcoTxPolicyFirmwareLarAuto) break;
        r->diag.faultStage = MarcoUmdfFaultStageRegOrRfKill;
        r->diag.faultReason = MarcoUmdfFaultReasonRegulatoryRevoked;
        return MARCO_STATUS_DEVICE_CONFIGURATION_ERROR;
    case MarcoRtCommandReply:
        /* Linux v6.12 pcie/rx.c iwl_pcie_rx_handle_rb: some uCode notifications
         * (e.g. BA_NOTIF 0xc5, RX_PHY_CMD 0xc0, statistics 0x9d) omit SEQ_RX_FRAME.
         * Never treat unsolicited frames arriving with no pending command (or on a
         * non-matching group/opcode) as a fatal host-command protocol error. */
        if (!r->commandDeadline100ns) break;
        if (packet[6] != r->pendingSeq) {
            if (packet[5] != r->pendingGroup && !(packet[5] == 0u && r->pendingGroup == 1u))
                break;
            if (packet[5] <= 1u && (packet[4] == 0xc5u || packet[4] == 0xc0u || packet[4] == 0x9du))
                break;
            MarcoUmdfRecordCmdDiag(r, MarcoUmdfPendingCmdStage(r),
                MarcoUmdfFaultReasonSequenceMismatch, packet, bytes, NULL);
            return MARCO_STATUS_DEVICE_PROTOCOL_ERROR;
        }
        {
            MarcoUmdfFaultStage cmdStage = MarcoUmdfPendingCmdStage(r);
            MarcoDiscoveryReplyDiag discDiag = { 0 };
            int match = MarcoUmdfMatchCommandDiag(r, p, packet, bytes, &discDiag);
            if (discDiag.grantStageBefore == 1u) cmdStage = MarcoUmdfFaultStageDiscoveryStaCfg;
            else if (discDiag.grantStageBefore == 3u) cmdStage = MarcoUmdfFaultStageDiscoveryQueueCfg;
            if (match != 1) {
                MarcoUmdfFaultReason reason = discDiag.grantStageBefore ?
                    MarcoUmdfMapDiscoveryReason(discDiag.reason) :
                    MarcoUmdfFaultReasonCommandRejected;
                MarcoUmdfRecordCmdDiag(r, cmdStage, reason, packet, bytes, &discDiag);
                return MARCO_STATUS_DEVICE_PROTOCOL_ERROR;
            }
            if (!MarcoQ0RuntimeAck(&r->q0, r->pendingGroup, r->pendingOp, r->pendingSeq)) {
                MarcoUmdfRecordCmdDiag(r, cmdStage, MarcoUmdfFaultReasonHostQ0AckFailed,
                    packet, bytes, &discDiag);
                return MARCO_STATUS_DEVICE_PROTOCOL_ERROR;
            }
        }
        if (r->power.phase == MarcoPowerReady && r->power.hasTemperature) {
            obs->powerState = 2u;
            obs->temperatureC = r->power.temperatureC;
        }
        if (r->mac.phase == MarcoMacListening && r->phy.confirmed && r->phy.phase == MarcoPhyIdle) {
            if (r->followChange && r->mac.channel && (r->mac.channel != r->phy.confirmed ||
                r->mac.operatingClass != r->phy.operatingClass)) {
                MarcoUmdfSatInc(&obs->peerRetunes);
                if ((r->mac.channel <= 13u) != (r->phy.confirmed <= 13u))
                    MarcoUmdfSatInc(&obs->crossBandRetunes);
            }
            r->followChange = 0;
            r->mac.channel = r->phy.confirmed;
            r->mac.operatingClass = r->phy.operatingClass;
            obs->channel = r->phy.confirmed;
        }
        r->commandDeadline100ns = 0;
        r->pendingGroup = 0;
        r->pendingOp = 0;
        r->pendingSeq = 0;
        break;
    case MarcoRtTxReply:
        if (MarcoRuntimeTxReport(packet, bytes)) MarcoUmdfSatInc(&obs->txNotifications);
        if (MarcoUmdfDiscoveryRadioComplete(r, packet, bytes, now100ns) < 0) {
            r->faultWords[0] = MarcoAx101AliveLe32(packet);
            r->faultWords[1] = MarcoAx101AliveLe32(packet + 4u);
            r->diag.faultStage = MarcoUmdfFaultStageTxCompletion;
            r->diag.faultReason = MarcoUmdfFaultReasonTxCompletionRejected;
            r->diag.queueNumber = r->discoveryTx.grant.queue;
            r->diag.queueWritePtr = r->discoveryTx.grant.pointer;
            return MARCO_STATUS_DEVICE_PROTOCOL_ERROR;
        }
        break;
    case MarcoRtMpdu:
        if (r->diag.rxMpduPackets != 0xffffu) ++r->diag.rxMpduPackets;
        if ((r->mac.phase == MarcoMacListening || r->runtime.phase == MarcoUmdfRtPhy) && r->phy.confirmed) {
            MarcoAwdlRxEvent frame;
            MarcoAwdlRxFilter rxFilter;
            uint64_t airborne = 0;
            int canPreemptSilent;
            r->filter.channel = r->phy.confirmed;
            if (r->multiPeerMode) {
                static const uint8_t multiPeerMac[6] = { 0x02u, 0xffu, 0xffu, 0xffu, 0xffu, 0xfeu };
                memcpy(r->filter.peer, multiPeerMac, 6u);
                if (r->runtime.phase != MarcoUmdfRtPhy &&
                    !MarcoUmdfLeaseUntil(r->lease, obs->generation, now100ns)) {
                    MarcoUmdfForgetPeer(r);
                }
                rxFilter = r->filter;
                switch (MarcoRxReadAwdlMpdu(5u, &rxFilter, packet, bytes, &frame)) {
                case MarcoAwdlRxAction:
                    if ((r->runtime.phase == MarcoUmdfRtPhy ||
                         MarcoUmdfLeaseUntil(r->lease, obs->generation, now100ns)) &&
                        MarcoUmdfFrameTime(ctx->io, ctx->ops, r, frame.gp2Microseconds, &airborne) &&
                        MarcoUmdfUpsertMultiPeer(r, &frame, airborne, now100ns)) {
                        MarcoUmdfSatInc(&obs->awdlActions);
                    }
                    break;
                case MarcoAwdlRxIpv6: {
                    int isL2Retry = bytes > 95u && (packet[73] & 0x08u) != 0u;
                    if (!MarcoUmdfIsDuplicateUnicastMpdu(r, frame.source, frame.destination,
                            frame.sequence, isL2Retry, now100ns)) {
                        MarcoUmdfDeliverRxIpv6Frame(ctx, &frame, now100ns);
                    }
                    break;
                }
                default:
                    if (r->mac.phase == MarcoMacListening) {
                        MarcoAwdlRxEvent subEvents[16];
                        unsigned subCount = MarcoRxReadAwdlAmsduIpv6(5u, &r->filter, packet, bytes, subEvents);
                        unsigned subIdx;
                        if (subCount > 0u) {
                            int isL2Retry = bytes > 95u && (packet[73] & 0x08u) != 0u;
                            if (!MarcoUmdfIsDuplicateUnicastMpdu(r, subEvents[0].source,
                                    subEvents[0].destination, subEvents[0].sequence, isL2Retry, now100ns)) {
                                for (subIdx = 0u; subIdx < subCount; ++subIdx)
                                    MarcoUmdfDeliverRxIpv6Frame(ctx, &subEvents[subIdx], now100ns);
                            }
                        } else {
                            MarcoUmdfRecordDiagDroppedUnicastMpdu(r, now100ns, packet, bytes);
                        }
                    }
                    break;
                }
                break;
            }
            if (r->heardPeer.generation && r->runtime.phase != MarcoUmdfRtPhy &&
                !MarcoUmdfLeaseUntil(r->lease, obs->generation, now100ns)) {
                MarcoUmdfForgetPeer(r);
            } else if (r->runtime.phase != MarcoUmdfRtPhy &&
                       MarcoUmdfNonTcpDwellExpired(r, now100ns)) {
                int wasBound = r->discoveryTx.proof.bound != 0u;
                MarcoUmdfRecordPeerCooldown(&r->discoveryTx, r->filter.peer, now100ns, wasBound);
                MarcoUmdfForgetPeer(r);
            }
            canPreemptSilent = MarcoUmdfCanPreemptSilentPeer(r, now100ns);
            rxFilter = r->filter;
            /* Allow parsing a candidate action frame when the current peer is either dead/expired
             * or an idle unproven passerby past the 1.5s silent preemption threshold. */
            if (r->heardPeer.generation) {
                unsigned unboundCycles = (MarcoSingleChannelPolicy(&r->policy.active) && r->discoveryTx.proof.trafficSeen)
                    ? (unsigned)MarcoPeerActiveCycles : 1u;
                if (!MarcoHeardPeerAlive(&r->heardPeer, obs->generation, now100ns, MarcoUmdfHasActivePeerPort(r)) ||
                    (!r->discoveryTx.proof.bound && !MarcoHeardScheduleActive(&r->heardPeer, obs->generation, now100ns, unboundCycles)) ||
                    (canPreemptSilent && bytes > 72u && (packet[72] & 0xfcu) == 0xd0u)) {
                    memset(rxFilter.peer, 0, sizeof(rxFilter.peer));
                }
            }
            switch (MarcoRxReadAwdlMpdu(5u, &rxFilter, packet, bytes, &frame)) {
            case MarcoAwdlRxAction:
                if ((r->runtime.phase == MarcoUmdfRtPhy ||
                     MarcoUmdfLeaseUntil(r->lease, obs->generation, now100ns)) &&
                    MarcoUmdfFrameTime(ctx->io, ctx->ops, r, frame.gp2Microseconds, &airborne)) {
                    MarcoHeardSchedule candidate;
                    if ((!r->heardPeer.generation || memcmp(frame.source, r->filter.peer, 6) != 0) &&
                        MarcoUmdfIsPeerCooledDown(r, frame.source, now100ns)) {
                        break;
                    }
                    if (r->heardPeer.generation && memcmp(frame.source, r->filter.peer, 6) != 0) {
                        unsigned unboundCycles = (MarcoSingleChannelPolicy(&r->policy.active) && r->discoveryTx.proof.trafficSeen)
                            ? (unsigned)MarcoPeerActiveCycles : 1u;
                        if ((!MarcoHeardPeerAlive(&r->heardPeer, obs->generation, now100ns, MarcoUmdfHasActivePeerPort(r)) ||
                             (!r->discoveryTx.proof.bound && !MarcoHeardScheduleActive(&r->heardPeer, obs->generation, now100ns, unboundCycles)) ||
                             canPreemptSilent) &&
                            frame.body[6] == 3u &&
                            MarcoHeardAction(&frame, r->phy.operatingClass, &candidate)) {
                            if (canPreemptSilent)
                                MarcoUmdfRecordPeerCooldown(&r->discoveryTx, r->filter.peer, now100ns, 0);
                            MarcoUmdfForgetPeer(r);
                        } else {
                            break;
                        }
                    } else if (r->heardPeer.generation &&
                               !MarcoHeardPeerAlive(&r->heardPeer, obs->generation, airborne, MarcoUmdfHasActivePeerPort(r))) {
                        if (frame.body[6] == 3u &&
                            MarcoHeardAction(&frame, r->phy.operatingClass, &candidate)) {
                            MarcoUmdfForgetPeer(r);
                        } else {
                            break;
                        }
                    }
                    if (MarcoObserveHeardPeerAt(&r->heardPeer, &r->filter, &frame, obs->generation,
                            airborne, airborne, r->phy.operatingClass, MarcoUmdfHasActivePeerPort(r)))
                        MarcoUmdfSatInc(&obs->awdlActions);
                }
                break;
            case MarcoAwdlRxIpv6:
                MarcoUmdfDeliverRxIpv6Frame(ctx, &frame, now100ns);
                break;
            default:
                if (r->mac.phase == MarcoMacListening && r->heardPeer.generation) {
                    MarcoAwdlRxEvent subEvents[16];
                    unsigned subCount = MarcoRxReadAwdlAmsduIpv6(5u, &r->filter, packet, bytes, subEvents);
                    unsigned subIdx;
                    for (subIdx = 0u; subIdx < subCount; ++subIdx)
                        MarcoUmdfDeliverRxIpv6Frame(ctx, &subEvents[subIdx], now100ns);
                }
                break;
            }
        }
        break;
    default:
        break;
    }
    return MARCO_STATUS_SUCCESS;
}

static inline int32_t MarcoUmdfNextRuntimeCommand(void *io, const MarcoUmdfBootIoOps *ops,
    MarcoUmdfRadioEngine *r, uint32_t pendingIrqMask)
{
    const MarcoAwdlPhyPolicy *p = r->activePolicy ? &r->policy.active : &r->policy.receive;
    MarcoAwdlMacCommand mac;
    MarcoAwdlPhyCommand phy;
    MarcoPowerCommand power;
    MarcoPeerCommand discovery;
    const uint8_t *wire;
    size_t size;
    uint8_t sequence;
    uint64_t now100ns = MarcoUmdfNow100ns(io, ops);
    int32_t status;

    if (now100ns == UINT64_MAX) return MARCO_STATUS_UNSUCCESSFUL;
    if (r->commandDeadline100ns) {
        if (now100ns >= r->commandDeadline100ns) {
            MarcoUmdfRecordCmdDiag(r, MarcoUmdfPendingCmdStage(r),
                MarcoUmdfFaultReasonCommandTimeout, NULL, 0, NULL);
            return MARCO_STATUS_IO_TIMEOUT;
        }
        return MARCO_STATUS_SUCCESS;
    }
    if (r->power.phase == MarcoPowerIdle) return MARCO_STATUS_SUCCESS;
    if (r->power.phase != MarcoPowerReady) {
        if (!MarcoUmdfNextRuntimeSeq(r, &sequence) || !MarcoPowerNext(&r->power, sequence, &power))
            return MARCO_STATUS_INVALID_DEVICE_STATE;
        wire = power.wire;
        size = power.length;
        goto submit;
    }
    if (r->phy.phase == MarcoPhyIdle) {
        if (!r->phy.confirmed) return MARCO_STATUS_SUCCESS;
        r->runtime.channel = r->phy.confirmed;
        if (r->mac.phase == MarcoMacListening) {
            uint64_t until = MarcoUmdfLeaseUntil(r->lease, r->runtime.generation, now100ns);
            uint8_t ch = r->homeChannel, op = r->homeClass;
            unsigned slot, left;
            uint16_t aw;
            const MarcoHeardPeer *peer = &r->heardPeer;
            r->runtime.phase = MarcoUmdfRtListening;
            r->runtime.setupReason = MarcoUmdfSetupNone;

            if (r->multiPeerMode) {
                MarcoUmdfSyncPrimaryPeer(r, now100ns);
                if (until && !peer->generation && r->discoveryTx.clockStarted &&
                    r->discoveryTx.grant.stage == 4u && now100ns / 10u >= r->discoveryTx.epochUs) {
                    static const uint8_t sweepOrder[] = { 149u, 44u, 6u };
                    uint8_t sweepCh[3], sweepOp[3];
                    unsigned sweepCount = 0u, si;
                    for (si = 0u; si < 3u; ++si) {
                        uint8_t candCh = sweepOrder[si];
                        if (!MarcoAwdlPhyPermitted(p, candCh)) continue;
                        sweepCh[sweepCount] = candCh;
                        sweepOp[sweepCount] = (candCh >= 36u && MarcoAwdlPhyPermittedClass(p, candCh, 128u))
                            ? 128u : MarcoAwdlPhy20Class(candCh);
                        ++sweepCount;
                    }
                    if (sweepCount > 1u) {
                        uint64_t groupIdx = (now100ns / 10u - r->discoveryTx.epochUs) / (2u * MarcoPeerSlotUs);
                        unsigned pick = (unsigned)(groupIdx % sweepCount);
                        ch = sweepCh[pick];
                        op = sweepOp[pick];
                    }
                } else if (until && peer->generation && !peer->schedule.directMaster &&
                    MarcoHeardScheduleActive(peer, r->runtime.generation, now100ns, (unsigned)MarcoPeerActiveCycles) &&
                    MarcoAwdlPhyPermittedClass(p, peer->channel, peer->operatingClass)) {
                    ch = peer->channel;
                    op = peer->operatingClass;
                }
                if (until && peer->schedule.directMaster &&
                    MarcoHeardScheduleActive(peer, r->runtime.generation, now100ns, (unsigned)MarcoPeerActiveCycles) &&
                    MarcoHeardPositionMulti(&peer->schedule, (uint32_t)((now100ns - peer->seen100ns) / 10u),
                        (unsigned)MarcoPeerActiveCycles, &slot, &left, &aw) &&
                    MarcoSocialGeometry(peer->schedule.channels[slot], peer->schedule.classes[slot]) &&
                    MarcoAwdlPhyPermittedClass(p, peer->schedule.channels[slot], peer->schedule.classes[slot])) {
                    ch = peer->schedule.channels[slot];
                    op = peer->schedule.classes[slot];
                }
            } else {
                if (until && !peer->generation && r->discoveryTx.clockStarted &&
                    r->discoveryTx.homeMifs >= 2u && now100ns / 10u >= r->discoveryTx.epochUs) {
                    uint64_t elapsed = now100ns / 10u - r->discoveryTx.epochUs;
                    if (elapsed % MarcoPeerCycleUs >= 15u * MarcoPeerSlotUs)
                        (void)MarcoListenGeometry(p, ch, op, elapsed / MarcoPeerCycleUs, &ch, &op);
                } else if (until && !peer->schedule.directMaster &&
                    MarcoHeardCurrent(peer, r->runtime.generation, now100ns) &&
                    MarcoAwdlPhyPermittedClass(p, peer->channel, peer->operatingClass)) {
                    ch = peer->channel;
                    op = peer->operatingClass;
                }
                if (until && peer->schedule.directMaster &&
                    MarcoHeardCurrent(peer, r->runtime.generation, now100ns) &&
                    MarcoHeardPosition(&peer->schedule, (uint32_t)((now100ns - peer->seen100ns) / 10u),
                        &slot, &left, &aw) &&
                    MarcoSocialGeometry(peer->schedule.channels[slot], peer->schedule.classes[slot]) &&
                    MarcoAwdlPhyPermittedClass(p, peer->schedule.channels[slot], peer->schedule.classes[slot])) {
                    ch = peer->schedule.channels[slot];
                    op = peer->schedule.classes[slot];
                }
            }
            if ((ch != r->phy.confirmed || op != r->phy.operatingClass) &&
                (!r->multiPeerMode || ((ch <= 13u) == (r->phy.confirmed <= 13u)))) {
                if (r->discoveryTx.pendingTx)
                    return MarcoUmdfDiscoveryRadioService(io, ops, r, pendingIrqMask, until);
                r->followChange = (uint8_t)(until && peer->generation);
                if (!MarcoAwdlPhyBeginClass(&r->phy, p, ch, op))
                    return MARCO_STATUS_DEVICE_CONFIGURATION_ERROR;
                goto nextControl;
            }
            if (until && r->discoveryTx.qualified && r->discoveryTx.grant.stage != 4u &&
                r->runtime.platformStatus == 0 && r->activePolicy) {
                int next;
                r->runtime.discoveryState = 1u;
                if (!MarcoUmdfNextRuntimeSeq(r, &sequence))
                    return MARCO_STATUS_INVALID_DEVICE_STATE;
                next = MarcoUmdfDiscoveryRadioNext(&r->discoveryTx, &r->stage, sequence, &discovery);
                if (next < 0) return MARCO_STATUS_DEVICE_PROTOCOL_ERROR;
                if (next == 1) {
                    wire = discovery.wire;
                    size = discovery.length;
                    goto submit;
                }
            }
            return MarcoUmdfDiscoveryRadioService(io, ops, r, pendingIrqMask, until);
        }
        r->runtime.phase = MarcoUmdfRtPhy;
        if (!r->activePolicy || !r->mac.generation) return MARCO_STATUS_SUCCESS;
    }

nextControl:
    if (!MarcoUmdfNextRuntimeSeq(r, &sequence)) return MARCO_STATUS_INVALID_DEVICE_STATE;
    if (r->phy.phase != MarcoPhyIdle) {
        if (!MarcoAwdlPhyNext(&r->phy, p, sequence, &phy)) return MARCO_STATUS_INVALID_DEVICE_STATE;
        wire = phy.bytes;
        size = sizeof(phy.bytes);
    } else {
        if (!MarcoAwdlMacNext(&r->mac, &r->phy, p, sequence, &mac)) return MARCO_STATUS_INVALID_DEVICE_STATE;
        wire = mac.wire;
        size = mac.length;
    }

submit:
    status = MarcoUmdfSendRuntimeCmd(io, ops, r, wire, size);
    if (status == 0) {
        r->pendingGroup = wire[1];
        r->pendingOp = wire[0];
        r->pendingSeq = sequence;
        r->commandDeadline100ns = now100ns + 20000000u; /* 2 seconds */
    }
    return status;
}

static inline int32_t MarcoUmdfServiceRadio(void *io, const MarcoUmdfBootIoOps *ops,
    MarcoUmdfRadioEngine *r, uint32_t events)
{
    uint64_t now100ns;
    int32_t status;
    if (r->cancelRequested) return MARCO_STATUS_CANCELLED;
    if (events & MarcoIrqRfKill) {
        r->diag.faultStage = MarcoUmdfFaultStageRegOrRfKill;
        r->diag.faultReason = MarcoUmdfFaultReasonPoweredOffOrHwError;
        return MARCO_STATUS_DEVICE_POWERED_OFF;
    }
    if (events & MarcoIrqError) {
        r->diag.faultStage = MarcoUmdfFaultStageRegOrRfKill;
        r->diag.faultReason = MarcoUmdfFaultReasonPoweredOffOrHwError;
        return MARCO_STATUS_DEVICE_HARDWARE_ERROR;
    }
    now100ns = MarcoUmdfNow100ns(io, ops);
    if (now100ns == UINT64_MAX) return MARCO_STATUS_UNSUCCESSFUL;
    if (r->heardPeer.generation && r->runtime.phase != MarcoUmdfRtPhy &&
        !MarcoUmdfLeaseUntil(r->lease, r->runtime.generation, now100ns)) {
        MarcoUmdfForgetPeer(r);
    }
    if (r->commandDeadline100ns && now100ns >= r->commandDeadline100ns) {
        MarcoUmdfRecordCmdDiag(r, MarcoUmdfPendingCmdStage(r),
            MarcoUmdfFaultReasonCommandTimeout, NULL, 0, NULL);
        return MARCO_STATUS_IO_TIMEOUT;
    }

    if ((events & MarcoIrqRx) || r->firstDrain) {
        MarcoUmdfPacketCtx pktCtx = { io, ops, r };
        r->firstDrain = 0;
        if (events & MarcoIrqRx) MarcoUmdfSatInc(&r->runtime.irqRxBatches);
        r->clockTried = 0;
        status = MarcoUmdfAweDrainRuntime(&r->stage, MarcoUmdfRuntimePacket, &pktCtx);
        if (status != 0) return status;
        if (r->stage.rxState.producer != r->stage.postedRx) {
            status = MarcoUmdfPostRx(io, ops, r->stage.rxState.producer);
            if (status != 0) return status;
            r->stage.postedRx = r->stage.rxState.producer;
        }
    }
    now100ns = MarcoUmdfNow100ns(io, ops);
    if (now100ns == UINT64_MAX) return MARCO_STATUS_UNSUCCESSFUL;
    MarcoUmdfExpirePeer(r, now100ns);
    status = r->cancelRequested ? MARCO_STATUS_CANCELLED :
        MarcoUmdfNextRuntimeCommand(io, ops, r, 0u);
    if (status == 0) ops->rearmIrqs(io);
    return status;
}

static inline uint32_t MarcoUmdfComputeNextWaitMs(void *io, const MarcoUmdfBootIoOps *ops,
    MarcoUmdfRadioEngine *r)
{
    uint64_t now100ns = MarcoUmdfNow100ns(io, ops);
    int discovery;
    uint32_t waitMs;
    if (now100ns == UINT64_MAX) return 5u;
    discovery = r->runtime.phase == MarcoUmdfRtListening &&
        (r->runtime.discoveryState == 3u ||
         MarcoUmdfLeaseUntil(r->lease, r->runtime.generation, now100ns) != 0u);
    waitMs = discovery ? 10u : 250u;
    if (discovery) {
        int singleActive = MarcoSingleChannelPolicy(&r->policy.active) && MarcoUmdfHasActivePeerPort(r);
        unsigned maxCycles = (r->multiPeerMode || singleActive) ? (unsigned)MarcoPeerActiveCycles : 1u;
        unsigned slot = 0, leftUs = 0;
        uint16_t aw = 0;
        if (r->multiPeerMode && r->discoveryTx.unicastRetries != 0u) {
            uint32_t retryStepMs = r->discoveryTx.unicastRetries <= 4u ? 3u : 8u;
            if (waitMs > retryStepMs) waitMs = retryStepMs;
        }
        if (!r->heardPeer.generation && r->discoveryTx.clockStarted &&
            now100ns / 10u >= r->discoveryTx.epochUs) {
            leftUs = MarcoPeerSlotUs -
                (unsigned)((now100ns / 10u - r->discoveryTx.epochUs) % MarcoPeerSlotUs);
            if (leftUs < 10000u) waitMs = leftUs / 1000u + 1u;
        } else if (r->heardPeer.schedule.directMaster &&
            MarcoHeardScheduleActive(&r->heardPeer, r->runtime.generation, now100ns, maxCycles) &&
            MarcoHeardPositionMulti(&r->heardPeer.schedule,
                (uint32_t)((now100ns - r->heardPeer.seen100ns) / 10u), maxCycles, &slot, &leftUs, &aw)) {
            if (leftUs < 10000u) waitMs = leftUs / 1000u + 1u;
            if (singleActive && r->heardPeer.schedule.channels[slot] != r->mac.channel &&
                r->heardPeer.schedule.channels[(slot + 1u) & 15u] == r->mac.channel &&
                leftUs < 20000u) {
                uint32_t toNext = leftUs / 1000u + 1u;
                if (toNext < waitMs) waitMs = toNext;
            }
        }
        if (r->lease &&
            (((r->lease->port.tx.count != 0u || r->discoveryTx.proof.answerUntil > now100ns ||
               (singleActive && !r->discoveryTx.proof.bound)) &&
              MarcoUmdfPeerWindowUntil(r, now100ns, 0) > now100ns) ||
             (r->lease->port.tx.count != 0u && MarcoUmdfCanAttemptMultiPeerUnicast(r) &&
              MarcoPortPeekWindow(&r->lease->port, 1, 0, now100ns) != NULL) ||
             (r->multiPeerMode && r->discoveryTx.proof.open &&
              r->discoveryTx.unicastRetries == 0u &&
              MarcoUmdfPickMultiPeerProbeTarget(r, now100ns, NULL) != NULL) ||
             (r->lease->port.tx.count != 0u && MarcoUmdfPeerWindowUntil(r, now100ns, 1) > now100ns)) &&
            waitMs > 1u) {
            waitMs = 1u;
        }
    }
    return waitMs < 1u ? 1u : waitMs;
}

static inline int32_t MarcoUmdfStopRadioEngine(void *io, const MarcoUmdfBootIoOps *ops,
    MarcoUmdfRadioEngine *r)
{
    int32_t stopStatus = MARCO_STATUS_SUCCESS;
    int aweReleased;
    MarcoUmdfLeaseEndGeneration(r->lease);
    r->discoveryTx.clockStarted = 0;
    MarcoUmdfForgetPeer(r);
    if (r->irqArmed) {
        ops->disarmIrqs(io);
        r->irqArmed = 0;
    }
    if (r->nicClaimed || r->dmaExposed) {
        if (r->stage.pinnedForDmaSafety) {
            (void)MarcoUmdfAweRelease(&r->stage);
            r->diag.unreleasedAwePages = (uint32_t)(r->stage.unreleasedPages > UINT32_MAX ?
                UINT32_MAX : r->stage.unreleasedPages);
            r->diag.stopCleanupStatus = MARCO_STATUS_DEVICE_HUNG;
            return MARCO_STATUS_DEVICE_HUNG;
        }
        stopStatus = MarcoUmdfStopNic(io, ops, r->dmaExposed);
        if (stopStatus != 0 && r->dmaExposed) {
            r->stage.pinnedForDmaSafety = 1;
            (void)MarcoUmdfAweRelease(&r->stage);
            r->diag.unreleasedAwePages = (uint32_t)(r->stage.unreleasedPages > UINT32_MAX ?
                UINT32_MAX : r->stage.unreleasedPages);
            r->diag.stopCleanupStatus = stopStatus;
            return stopStatus;
        }
    }
    if (stopStatus == 0) {
        r->nicClaimed = 0;
        r->diag.deviceStopped = 1;
    }
    r->dmaExposed = 0;
    aweReleased = MarcoUmdfAweRelease(&r->stage);
    r->diag.unreleasedAwePages = (uint32_t)(r->stage.unreleasedPages > UINT32_MAX ?
        UINT32_MAX : r->stage.unreleasedPages);
    if (!aweReleased && stopStatus == 0)
        stopStatus = MARCO_STATUS_MEMORY_NOT_ALLOCATED;
    r->diag.stopCleanupStatus = stopStatus;
    if (r->runtime.phase != MarcoUmdfRtFault) {
        MarcoBoardPolicyRevoke(&r->policy);
        MarcoAwdlPhyInvalidate(&r->phy);
        MarcoAwdlMacInvalidate(&r->mac);
        r->runtime.phase = MarcoUmdfRtInactive;
        r->runtime.channel = 0;
        r->runtime.allowedSocial20 = 0;
        r->runtime.powerState = 0;
        r->runtime.discoveryState = 0;
        r->runtime.setupReason = MarcoUmdfSetupNone;
    }
    return stopStatus;
}

/* Full boot -> ALIVE -> optional PNVM -> 7-command NVM/MCC init -> AWDL runtime start.
 * Leaves the radio live when MarcoUmdfStartRuntime enters Control/Listening/Phy. */
static inline int32_t MarcoUmdfBootAndStartRadio(
    void *aweHost, const MarcoAweHostOps *aweOps,
    void *ioHost, const MarcoUmdfBootIoOps *ioOps,
    int remappingActive, int interruptsReady,
    const MarcoUmdfPlatformSnapshot *plat,
    const uint8_t *verifiedImage, size_t imageLength, const MarcoAx101FirmwareLayout *layout,
    uintptr_t *batchBuffer, size_t batchCapacity, uint64_t *pfnBitmap, size_t bitmapWords,
    uint64_t generation, MarcoUmdfRadioEngine *r, MarcoUmdfAliveStage *outStage)
{
    MarcoInitState init = { 0 };
    int32_t aweStatus = MARCO_STATUS_INSUFFICIENT_RESOURCES;
    int32_t status;
    int32_t combinedPlatformStatus;
    int trustedPlatMcc = 0;
    MarcoUmdfDiscoveryLease *savedLease = r->lease;
    uint32_t (*savedPeek)(void *) = r->peekPendingIrqs;
    init.txPolicy = (uint8_t)MARCO_TX_REGULATORY_POLICY;

    *outStage = MarcoUmdfAliveRemappingActive;
    if (r->stage.pinnedForDmaSafety) return MARCO_STATUS_DEVICE_HUNG;
    if (r->nicClaimed || r->dmaExposed || r->stage.window || r->stage.retainedCount ||
        r->stage.unreleasedPages || r->stage.releaseFailed)
        return MARCO_STATUS_INVALID_DEVICE_STATE;
    if (remappingActive) return MARCO_STATUS_NOT_SUPPORTED;
    *outStage = MarcoUmdfAliveInterruptsNotReady;
    if (!interruptsReady) return MARCO_STATUS_DEVICE_CONFIGURATION_ERROR;

    memset(r, 0, sizeof(*r));
    r->lease = savedLease;
    r->peekPendingIrqs = savedPeek;
    r->txPolicy = init.txPolicy;
    r->multiPeerMode = (uint8_t)(init.txPolicy == MarcoTxPolicyFirmwareLarAuto);
    if (plat) {
        r->diag.platformMccSource = plat->mccSource;
        r->diag.platformSarState = plat->sarState;
        r->diag.windowsGeoConflict = plat->windowsGeoConflict;
        r->diag.platformMccRaw = plat->platformMcc;
        r->diag.windowsGeoRaw = plat->windowsGeoHint;
    }

    *outStage = MarcoUmdfAliveAweStagingFailed;
    if (!MarcoUmdfAweStageRadioFirmwareEx(aweHost, aweOps, MarcoAx101ProfileSofHr1,
            0x430u, plat ? plat->step : NULL, 1, verifiedImage, imageLength, layout,
            batchBuffer, batchCapacity, pfnBitmap, bitmapWords, &r->stage, &aweStatus)) {
        r->diag.unreleasedAwePages = (uint32_t)(r->stage.unreleasedPages > UINT32_MAX ?
            UINT32_MAX : r->stage.unreleasedPages);
        if (r->stage.unreleasedPages) r->diag.stopCleanupStatus = MARCO_STATUS_MEMORY_NOT_ALLOCATED;
        return aweStatus < 0 ? aweStatus : MARCO_STATUS_INSUFFICIENT_RESOURCES;
    }

    *outStage = MarcoUmdfAlivePrepareNicFailed;
    {
        int claimed = 0, exposed = 0;
        status = MarcoUmdfPrepareNic(ioHost, ioOps, &claimed);
        r->nicClaimed = (uint8_t)claimed;
        if (status != 0) goto failStop;
        if (!ioOps->armIrqs(ioHost)) {
            status = MARCO_STATUS_DEVICE_NOT_READY;
            goto failStop;
        }
        r->irqArmed = 1;
        *outStage = MarcoUmdfAliveStartFailed;
        status = MarcoUmdfStartFirmware(ioHost, ioOps, &r->stage, &exposed);
        r->dmaExposed = (uint8_t)exposed;
        if (status != 0) goto failStop;
    }

    *outStage = MarcoUmdfAliveWaitFailed;
    status = MarcoUmdfAwaitAlive(ioHost, ioOps, &r->stage, &r->alive);
    if (status != 0) goto failStop;
    r->aliveDelivered = 1;
    *outStage = MarcoUmdfAliveSucceeded;

    r->init.initStatus = MarcoUmdfRunOptionalPnvm(ioHost, ioOps, r, &init, layout, plat);
    if (r->init.initStatus != 0) {
        r->init.initResult = MarcoUmdfInitNeedsPlatformNvm;
        status = r->init.initStatus;
        goto failStop;
    }

    r->init.initStatus = MarcoUmdfRunInitExchange(ioHost, ioOps, r, &init, MarcoInitTxAntenna);
    r->init.initResult = r->init.initStatus == 0 ? MarcoUmdfInitNvmRead : MarcoUmdfInitExchangeFailed;
    if (r->init.initResult != MarcoUmdfInitNvmRead) {
        status = r->init.initStatus;
        goto failStop;
    }

    r->init.nvmVersion = init.nvmVersion;
    r->init.channels = init.channelCount;
    r->init.txChains = init.txChains;
    r->init.rxChains = init.rxChains;
    init.allowedTxAntennas = (layout->txAntennaVersion == 1u && layout->hasPhySku) ?
        layout->imageTxAntennas : 0u;
    r->init.antennaStatus = (init.txChains & init.allowedTxAntennas) ?
        MarcoUmdfRunInitExchange(ioHost, ioOps, r, &init, MarcoInitBluetoothCoex) :
        MARCO_STATUS_NOT_SUPPORTED;
    if (r->init.antennaStatus != 0) { status = r->init.antennaStatus; goto failStop; }
    r->init.appliedTxChains = init.txChains & init.allowedTxAntennas;

    if (layout->btConfigVersion == 6u && layout->hasBtCapabilityWord)
        init.btModules = layout->btMplut ? 0x15u : 0x14u;
    r->init.btStatus = init.btModules ?
        MarcoUmdfRunInitExchange(ioHost, ioOps, r, &init, MarcoInitSocLatency) :
        MARCO_STATUS_NOT_SUPPORTED;
    if (r->init.btStatus != 0) { status = r->init.btStatus; goto failStop; }
    r->init.btModules = init.btModules;

    init.soc7a70Ready = (uint8_t)(layout->socLatencySupport &&
        layout->socConfigVersion == 2u && layout->scanRequestVersion == 17u);
    r->init.socStatus = init.soc7a70Ready ?
        MarcoUmdfRunInitExchange(ioHost, ioOps, r, &init, MarcoInitReadCurrentMcc) :
        MARCO_STATUS_NOT_SUPPORTED;
    if (r->init.socStatus != 0) { status = r->init.socStatus; goto failStop; }
    r->init.socXtalUs = MarcoSoc7a70XtalUs;

    init.currentMccReady = (uint8_t)(init.nvmLar && layout->larSupport && layout->mccApi &&
        layout->mcc11ax && layout->mccCmdVersion == 1u && layout->mccReplyVersion == 5u);
    r->init.currentMccStatus = init.currentMccReady ?
        MarcoUmdfRunInitExchange(ioHost, ioOps, r, &init, MarcoInitCommandCount) :
        MARCO_STATUS_NOT_SUPPORTED;
    if (r->init.currentMccStatus == 0) r->init.currentMcc = init.regulatory;

    /* Refresh platform diagnostics in case plat was populated during first AWE impersonation. */
    if (plat) {
        r->diag.platformMccSource = plat->mccSource;
        r->diag.platformSarState = plat->sarState;
        r->diag.windowsGeoConflict = plat->windowsGeoConflict;
        r->diag.platformMccRaw = plat->platformMcc;
        r->diag.windowsGeoRaw = plat->windowsGeoHint;
    }

    combinedPlatformStatus = MARCO_STATUS_NOT_SUPPORTED;
    if (init.txPolicy == MarcoTxPolicyFirmwareLarCh6 ||
        init.txPolicy == MarcoTxPolicyFirmwareLarAuto) {
        if (!plat) {
            combinedPlatformStatus = MARCO_STATUS_DEVICE_CONFIGURATION_ERROR;
        } else if (plat->emptyPnvmOemStatus != 0) {
            combinedPlatformStatus = plat->emptyPnvmOemStatus;
        } else if (plat->emptyPnvmBaseStatus != 0) {
            combinedPlatformStatus = plat->emptyPnvmBaseStatus;
        } else if (plat->acpiOverrideMask != 0u ||
                   plat->sarState == MarcoPlatSarRestricted ||
                   plat->sarState == MarcoPlatSarError ||
                   plat->uefiSarState == MarcoPlatSarRestricted ||
                   plat->uefiSarState == MarcoPlatSarError ||
                   plat->acpiSarState == MarcoPlatSarRestricted ||
                   plat->acpiSarState == MarcoPlatSarError) {
            combinedPlatformStatus = MARCO_STATUS_NOT_SUPPORTED;
        } else {
            combinedPlatformStatus = 0;
        }
    } else if (plat) {
        if (plat->acpiPlatformStatus != 0) combinedPlatformStatus = plat->acpiPlatformStatus;
        else if (plat->uefiPlatformStatus != 0) combinedPlatformStatus = plat->uefiPlatformStatus;
        else if (plat->emptyPnvmOemStatus != 0) combinedPlatformStatus = plat->emptyPnvmOemStatus;
        else if (plat->emptyPnvmBaseStatus != 0) combinedPlatformStatus = plat->emptyPnvmBaseStatus;
        else if (plat->sarState == MarcoPlatSarVerifiedClear &&
                 plat->uefiSarState == MarcoPlatSarVerifiedClear &&
                 plat->acpiSarState == MarcoPlatSarVerifiedClear &&
                 plat->acpiOverrideMask == 0u)
            combinedPlatformStatus = 0;
    }

    trustedPlatMcc = plat != NULL &&
        (plat->mccSource == MarcoPlatMccSourceUefiWrdd || plat->mccSource == MarcoPlatMccSourceAcpiWrdd) &&
        plat->platformMccSourceTrusted == 1u &&
        plat->biosCandidateDomain != 0u &&
        MarcoRegIsTrustedBiosWrddMcc(plat->platformMccRaw32);

    if (init.txPolicy == MarcoTxPolicyFirmwareLarAuto) {
        if (r->init.currentMccStatus == 0 && !init.regulatoryStale && combinedPlatformStatus == 0 &&
            (init.regulatory.country == 0u || init.regulatory.country == MARCO_MCC_WORLD_00 ||
             init.regulatory.country == MARCO_MCC_UNKNOWN_ZZ ||
             init.regulatory.source == MarcoMccSourceUninitialized)) {
            uint16_t autoTargetMcc = 0u;
            if (trustedPlatMcc) {
                autoTargetMcc = plat->biosCandidateDomain;
            } else if (plat && !plat->windowsGeoConflict &&
                       MarcoRegIsOfficiallyAssignedAlpha2(plat->windowsGeoHint)) {
                autoTargetMcc = plat->windowsGeoHint;
            }
            if (autoTargetMcc != 0u) {
                status = MarcoUmdfTryApplyAutoLarMcc(ioHost, ioOps, r, &init, autoTargetMcc);
                if (status != 0) goto failStop;
                r->init.currentMcc = init.regulatory;
            }
        }
    } else if (r->init.currentMccStatus == 0 && !init.regulatoryStale &&
        trustedPlatMcc && combinedPlatformStatus == 0 &&
        (init.regulatory.country == 0u || init.regulatory.country == MARCO_MCC_WORLD_00 ||
         init.regulatory.country == MARCO_MCC_UNKNOWN_ZZ || init.regulatory.source == MarcoMccSourceUninitialized)) {
        status = MarcoUmdfTryApplyBiosMcc(ioHost, ioOps, r, &init, plat->biosCandidateDomain, MarcoMccSourceBios);
        if (status != 0) goto failStop;
        r->init.currentMcc = init.regulatory;
    }

    if (MarcoRegIsOfficiallyAssignedAlpha2(init.regulatory.country)) {
        r->appliedCountryRaw = (uint16_t)init.regulatory.country;
    } else if (plat && !plat->windowsGeoConflict && MarcoRegIsOfficiallyAssignedAlpha2(plat->windowsGeoHint)) {
        r->appliedCountryRaw = plat->windowsGeoHint;
    }

    /* Separately record independently confirmed device effective regulatory domain.
     * MarcoCollectPlatformSnapshot ALWAYS leaves effectiveRegulatoryDomain == 0 so a
     * BIOS WRDD candidate alone (even echoed back by firmware as BIOS=2) NEVER opens active TX. */
    init.verifiedDeviceEffectiveDomain = plat ? plat->effectiveRegulatoryDomain : 0u;
    r->init.verifiedDeviceEffectiveDomain = init.verifiedDeviceEffectiveDomain;

    if (combinedPlatformStatus == 0) {
        if (init.txPolicy == MarcoTxPolicyFirmwareLarAuto) {
            if (!plat || plat->mccSource == MarcoPlatMccSourceConflict)
                combinedPlatformStatus = MARCO_STATUS_DEVICE_CONFIGURATION_ERROR;
        } else if (init.txPolicy == MarcoTxPolicyFirmwareLarCh6) {
            if (!plat || plat->mccSource == MarcoPlatMccSourceConflict) {
                combinedPlatformStatus = MARCO_STATUS_DEVICE_CONFIGURATION_ERROR;
            } else if (trustedPlatMcc && init.regulatory.country != plat->biosCandidateDomain) {
                combinedPlatformStatus = MARCO_STATUS_DEVICE_CONFIGURATION_ERROR;
            } else if (plat->mccSource == MarcoPlatMccSourceUntrusted &&
                       MarcoRegIsOfficiallyAssignedAlpha2(init.regulatory.country) &&
                       init.regulatory.country != plat->platformMccRaw32) {
                combinedPlatformStatus = MARCO_STATUS_DEVICE_CONFIGURATION_ERROR;
            }
        } else {
            int hasVerifiedEffective = (init.verifiedDeviceEffectiveDomain != 0u &&
                MarcoRegIsOfficiallyAssignedAlpha2(init.verifiedDeviceEffectiveDomain));
            if (!plat || plat->mccSource == MarcoPlatMccSourceConflict || plat->mccSource == MarcoPlatMccSourceInvalid) {
                combinedPlatformStatus = MARCO_STATUS_DEVICE_CONFIGURATION_ERROR;
            } else if (trustedPlatMcc) {
                if (init.regulatory.country != plat->biosCandidateDomain) {
                    /* Contradiction between verified BIOS WRDD candidate and firmware country. */
                    combinedPlatformStatus = MARCO_STATUS_DEVICE_CONFIGURATION_ERROR;
                } else if (!hasVerifiedEffective) {
                    /* Single-source BIOS WRDD candidate without an independently confirmed device
                     * effective regulatory domain MUST keep active TX gate CLOSED (passive RX only). */
                    combinedPlatformStatus = MARCO_STATUS_NOT_SUPPORTED;
                } else if (init.verifiedDeviceEffectiveDomain != init.regulatory.country) {
                    /* Contradiction between independently verified device effective domain and BIOS/firmware country. */
                    combinedPlatformStatus = MARCO_STATUS_DEVICE_CONFIGURATION_ERROR;
                } else if (!MarcoRegIsTrustedFirmwareMccSource(init.regulatory.source, init.regulatory.country)) {
                    /* Same country code from DEFAULT(7), MCC_API(9), ME(1), WIFI(5), etc.
                     * provides zero independent location proof -> keep active gate CLOSED. */
                    combinedPlatformStatus = MARCO_STATUS_NOT_SUPPORTED;
                }
            } else if (plat->mccSource == MarcoPlatMccSourceUntrusted) {
                /* BIOS WRDD returned an official non-CN code rejected by BiosWrddCnOnly:
                 * never trusted; active gate stays closed (contradiction if fw holds another trusted code). */
                if (MarcoRegIsTrustedFirmwareMccSource(init.regulatory.source, init.regulatory.country) &&
                    init.regulatory.country != plat->platformMccRaw32) {
                    combinedPlatformStatus = MARCO_STATUS_DEVICE_CONFIGURATION_ERROR;
                } else {
                    combinedPlatformStatus = MARCO_STATUS_NOT_SUPPORTED;
                }
            } else {
                /* No verified BIOS WRDD candidate: default-deny unproven firmware sources
                 * (including ME=1, DEFAULT=7, MCC_API=9, WIFI=5, and uncorroborated BIOS=2). */
                combinedPlatformStatus = MARCO_STATUS_NOT_SUPPORTED;
            }
        }
    }

    if (!r->cancelRequested && r->init.socXtalUs &&
        init.submitted == init.acknowledged && r->q0.published == r->q0.retired &&
        r->init.currentMccStatus == 0) {
        MarcoUmdfStartRuntime(ioHost, ioOps, r, &init, layout, combinedPlatformStatus, generation);
    }

    if (r->runtime.phase == MarcoUmdfRtInactive) {
        status = r->init.currentMccStatus != 0 ? r->init.currentMccStatus : MARCO_STATUS_DEVICE_NOT_READY;
        goto failStop;
    }
    return MARCO_STATUS_SUCCESS;

failStop:
    {
        int32_t stopStatus = MarcoUmdfStopRadioEngine(ioHost, ioOps, r);
        if (stopStatus != 0) {
            if (r->stage.pinnedForDmaSafety) *outStage = MarcoUmdfAliveStopUnconfirmed;
            return stopStatus;
        }
    }
    return status;
}

#endif

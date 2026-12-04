/* SPDX-License-Identifier: GPL-3.0-only */
/* Offline native replay adapter. Every firmware completion, queue reservation
 * and channel permission here is synthetic. This test DLL opens no device. */
#include "../../drivers/ax101/awdl_peer.h"
#include "../../drivers/ax101/runtime_rx.h"
#include <stdlib.h>
#include "../../drivers/ax101/awdl_peer_ring.h"

#if defined(_WIN32)
#define PROBE_API __declspec(dllexport)
#else
#define PROBE_API
#endif

typedef struct Probe {
    MarcoPeerRing ring;
    uint8_t tfds[MarcoPeerRingDepth * MarcoPeerTfdStride], counts[MarcoPeerByteCountBytes];
    uint8_t commands[MarcoPeerRingDepth * MarcoPeerCommandStride], bodies[MarcoPeerRingDepth * MarcoPeerBodyStride];
    MarcoAwdlPhyState phy;
    MarcoAwdlPhyPolicy policy;
    MarcoPeerState binding;
    MarcoPeerRadio radio;
    uint8_t peer[6];
    uint8_t sequence, operatingClass;
    /* Reconstruct at most one just-prepared unicast frame from its TX spans
     * for the opposite fixture station. Do not loop back the caller's input. */
    uint8_t pending[26 + 2304], txChannel, txClass;
    size_t pendingBytes;
    int64_t txAtUs, deadlineUs;
} Probe;

static int station(uint64_t mac)
{
    return mac && mac <= UINT64_C(0xffffffffffff) && !(mac & UINT64_C(0x010000000000));
}

static void address(uint64_t mac, uint8_t result[6])
{
    unsigned i;
    for (i = 0; i < 6; ++i) result[i] = (uint8_t)(mac >> (8u * (5u - i)));
}

PROBE_API void *MarcoProbeOpen(uint64_t local, uint64_t peer)
{
    /* Fixed, locally invented fixture permissions. No capture can expand these. */
    static const uint8_t allowed[] = {6, 36, 40, 44, 48, 149, 153, 157, 161};
    static const uint8_t allowed80[] = {44, 149};
    Probe *probe;
    size_t i;
    if (!station(local) || !station(peer) || local == peer) return NULL;
    probe = (Probe *)calloc(1, sizeof(*probe));
    if (!probe) return NULL;
    probe->policy.generation = 1; probe->policy.rxAntennaMask = 3;
    for (i = 0; i < sizeof(allowed); ++i)
        probe->policy.allowed[allowed[i] / 8u] |= (uint8_t)(1u << (allowed[i] % 8u));
    for (i = 0; i < sizeof(allowed80); ++i)
        probe->policy.allowed80[allowed80[i] / 8u] |= (uint8_t)(1u << (allowed80[i] % 8u));
    probe->radio.generation = 1;
    probe->radio.queueMask[0] = 1; /* command queue already owned in this model */
    probe->radio.nvmRead = 1; probe->radio.txChains = 3;
    address(local, probe->radio.local);
    address(peer, probe->peer);
    return probe;
}

static int runPeerCommands(Probe *probe)
{
    MarcoPeerCommand c;
    unsigned i;
    for (i = 0; i < 3 && probe->binding.phase != MarcoPeerReady && probe->binding.phase != MarcoPeerIdle; ++i) {
        uint8_t rx[16] = {4};
        size_t length = 8;
        if (!MarcoPeerNext(&probe->binding, &probe->radio, probe->sequence++, &c)) return 0;
        memcpy(rx + 4, c.wire, 4);
        if (c.wire[0] == 0x17 && c.wire[8] == 0) {
            /* Separate simulated firmware grant, including a non-zero initial write pointer. */
            rx[0] = 12; rx[8] = 3; rx[12] = 61; length = 16;
        }
        if (MarcoPeerComplete(&probe->binding, &probe->radio, rx, length) != 1) return 0;
    }
    return probe->binding.phase == MarcoPeerReady || probe->binding.phase == MarcoPeerIdle;
}

static int setupPeer(Probe *probe)
{
    /* Synthetic ALIVE, NVM, current MAC/link and private DMA mappings.
     * Rate and SCD versions are independently checked on the pinned image
     * by awdl_peer_checks. No captured address becomes a bus address. */
    const MarcoPeerDmaMap map = {0x400000, 0x500000};
    MarcoAx101FirmwareLayout fw = {0};
    fw.versionMinor = 0x6b44fa0b;
    fw.txCommandVersion = 10; fw.phyContextCommandVersion = 4; fw.rlcConfigCommandVersion = 2;
    fw.hasCdbCapabilityWord = fw.bindingCdbSupport = 1;
    fw.hasMldCapabilityWord = fw.mldSupport = 1;
    fw.rateConfigVersion = 4; fw.scdQueueVersion = 3; fw.scdQueueResponse = 2; fw.txResponseVersion = 7;
    probe->radio.linkReady = 1;
    return MarcoPeerBegin(&probe->binding, &probe->radio, &fw, &map, probe->peer, 0x150) && runPeerCommands(probe);
}

PROBE_API void MarcoProbeClose(void *context)
{
    Probe *probe = (Probe *)context;
    if (probe && MarcoPeerBeginClose(&probe->binding, &probe->radio, 1)) (void)runPeerCommands(probe);
    free(probe);
}

PROBE_API int MarcoProbeTune(void *context, uint8_t channel, uint8_t opclass)
{
    Probe *probe = (Probe *)context;
    unsigned i;
    if (!probe) return -1;
    probe->pendingBytes = 0;
    probe->operatingClass = 0;
    if (!MarcoAwdlPhyPermittedClass(&probe->policy, channel, opclass)) return 0;
    if (!MarcoAwdlPhyBeginClass(&probe->phy, &probe->policy, channel, opclass)) return -1;
    for (i = 0; i < 3 && probe->phy.phase != MarcoPhyIdle; ++i) {
        MarcoAwdlPhyCommand cmd;
        uint8_t ack[8] = {4};
        if (!MarcoAwdlPhyNext(&probe->phy, &probe->policy, probe->sequence++, &cmd)) return -1;
        if (cmd.bytes[1] == 1) {
            /* Independent fixture values from primary/center frequencies:
             * 44 is 10 MHz above center 42. 149 is 30 MHz below center 155.
             * Only acknowledge the actual encoded PHY geometry. */
            const uint8_t ctrlPos = opclass != 128 ? 0 : channel == 44 ? 4 : 1;
            uint8_t expected[8] = {0};
            expected[0] = channel; expected[4] = (uint8_t)(channel <= 13);
            expected[5] = opclass == 128 ? 2 : 0; expected[6] = ctrlPos;
            if (cmd.bytes[0] != 8 || memcmp(cmd.bytes + 16, expected, sizeof(expected))) return -1;
        }
        /* Reproduce the completion from the encoded q0 device command header. */
        memcpy(ack + 4, cmd.bytes, 4);
        if (MarcoAwdlPhyCompleteRx(&probe->phy, &probe->policy, ack, sizeof(ack)) != 1) return -1;
    }
    if (!MarcoAwdlPhyCanUseClass(&probe->phy, &probe->policy, channel, opclass)) return -1;
    if (probe->binding.phase != MarcoPeerReady && !setupPeer(probe)) return -1;
    probe->operatingClass = opclass;
    return 1;
}

PROBE_API int MarcoProbeTx(void *context, const uint8_t *frame, int length, uint8_t channel,
    uint8_t opclass, int64_t now, int64_t deadline)
{
    Probe *probe = (Probe *)context;
    MarcoAwdlTxWindow w;
    MarcoAwdlPreparedTx tx;
    size_t header, body;
    uint8_t expected[60] = {0};
    if (!probe) return -1;
    probe->pendingBytes = 0;
    if (!frame || length < 24 || length > 26 + 2304 || now < 0 || deadline <= now ||
        !MarcoAwdlPhyCanUseClass(&probe->phy, &probe->policy, channel, opclass) || probe->operatingClass != opclass)
        return -1;
    if (frame[4] & 1u) return 0; /* no multicast station in this test fixture */
    w.generation = probe->binding.queue.generation;
    w.allocationGeneration = probe->binding.queue.allocationGeneration;
    w.opensUs = (uint64_t)now;
    w.deadlineUs = (uint64_t)deadline;
    w.operatingClass = opclass;
    w.channel = channel;
    if (!MarcoAwdlTxPrepare(&probe->binding.queue, &probe->phy, &probe->policy, &w, (uint64_t)now,
            frame, (size_t)length, &tx) ||
        !MarcoAwdlTxReadyToPublish(&tx, &probe->binding.queue, &probe->phy, &probe->policy, &w, (uint64_t)now))
        return -1;
    header = frame[0] == 0x88 ? 26u : 24u;
    body = (size_t)length - header;
    expected[0] = 0x1c;
    expected[2] = (uint8_t)(probe->binding.queue.writePointer % 256u);
    expected[3] = 3;
    expected[4] = (uint8_t)length;
    expected[5] = (uint8_t)((unsigned)length >> 8);
    expected[6] = 2;
    expected[9] = header == 26 ? 0x2d : 0x0c;
    memcpy(expected + 32, frame, header);
    if (tx.tb0Length != 20 || tx.tb1Length != (header == 26 ? 40 : 36) || tx.tb2Length != body ||
        memcmp(tx.command, expected, sizeof(expected)) || memcmp(tx.body, frame + header, body))
        return -1;
    {
        MarcoAwdlTxQueue *q = &probe->binding.queue;
        MarcoPeerRingView view = {probe->tfds, probe->counts, probe->commands, probe->bodies,
            UINT64_C(0x100040000), UINT64_C(0x100080000)};
        const unsigned slot = q->writePointer & (MarcoPeerRingDepth - 1u);
        const uint8_t *tfd = probe->tfds + 256 * slot;
        uint8_t response[56] = {52,0,0,0,0x1c};
        uint16_t reclaimed;
        int acked;
        if ((!probe->ring.generation && !MarcoPeerRingAttach(&probe->ring,q)) ||
            !MarcoPeerRingStage(&probe->ring,&view,&tx,q,&probe->phy,&probe->policy,&w,(uint64_t)now) ||
            tfd[0] != 3 || MarcoAx101AliveLe16(tfd+2) != 20 || MarcoAx101AliveLe16(tfd+12) != tx.tb1Length ||
            MarcoAx101AliveLe16(tfd+22) != body || MarcoAx101AliveLe16(probe->counts+2*slot) != length)
            return -1;
        memcpy(probe->pending, probe->commands + 64 * slot + 32, header);
        memcpy(probe->pending + header, probe->bodies + 2304 * slot, body);
        MarcoPeerRingPublished(&probe->ring,q);
        response[8] = 1; response[41] = (uint8_t)(q->stationId << 4);
        response[42] = frame[0]; response[44] = (uint8_t)q->queueId; response[48] = 1;
        response[52] = (uint8_t)q->writePointer; response[53] = (uint8_t)(q->writePointer >> 8);
        if (!MarcoPeerRingComplete(&probe->ring,q->generation,q->allocationGeneration,7,response,
                sizeof(response),&reclaimed,&acked) || !acked || reclaimed != 1) return -1;
    }
    probe->pendingBytes = header + body;
    probe->txChannel = channel; probe->txClass = opclass;
    probe->txAtUs = now; probe->deadlineUs = deadline;
    return 1;
}

/* A one-shot modeled delivery of a selected peer's last native preparation.
 * Firmware header, RX status, receive clock and any header pad are synthetic.
 * No externally supplied raw frame or firmware response can enter here. */
PROBE_API int MarcoProbeReceive(void *senderContext, void *receiverContext, const uint8_t *expectedIpv6,
    int length, uint8_t channel, uint8_t opclass, int64_t nowUs)
{
    enum { MacOffset = 72 };
    Probe *sender = (Probe *)senderContext, *receiver = (Probe *)receiverContext;
    uint8_t packet[MacOffset + 26 + 2 + 2304] = {0};
    MarcoAwdlRxFilter filter;
    MarcoAwdlRxEvent event;
    size_t n, header, pad, mpduBytes, wireLength;
    uint32_t gp2;
    if (!sender) return -1;
    n = sender->pendingBytes;
    sender->pendingBytes = 0;
    if (!receiver || receiver == sender || !expectedIpv6 || length < 40 || length > 2304 - 16 || nowUs < 0 ||
        memcmp(sender->binding.queue.localMac,receiver->binding.queue.peerMac,6) ||
        memcmp(sender->binding.queue.peerMac,receiver->binding.queue.localMac,6)) return -1;
    if (!n || sender->txChannel != channel || sender->txClass != opclass ||
        sender->operatingClass != opclass || receiver->operatingClass != opclass ||
        nowUs < sender->txAtUs || nowUs >= sender->deadlineUs ||
        !MarcoAwdlPhyCanUseClass(&sender->phy,&sender->policy,channel,opclass) ||
        !MarcoAwdlPhyCanUseClass(&receiver->phy,&receiver->policy,channel,opclass)) return 0;
    header = sender->pending[0] == 0x88 ? 26u : 24u;
    if (n < header + 56 || n > header + 2304 ||
        memcmp(sender->pending + 4,receiver->binding.queue.localMac,6) ||
        memcmp(sender->pending + 10,receiver->binding.queue.peerMac,6)) return -1;
    pad = header == 26 ? 2u : 0u;
    mpduBytes = n + pad;
    wireLength = 4 + 64 + mpduBytes;
    packet[0]=(uint8_t)wireLength; packet[1]=(uint8_t)(wireLength >> 8);
    packet[4]=0xc1; packet[7]=0x80; /* RX_MPDU, legacy group, unsolicited */
    packet[8]=(uint8_t)mpduBytes; packet[9]=(uint8_t)(mpduBytes >> 8);
    packet[8+3] = pad ? 0x20 : 0;
    packet[8+12]=3; packet[8+42]=channel;
    gp2=(uint32_t)nowUs;
    packet[8+44]=(uint8_t)gp2; packet[8+45]=(uint8_t)(gp2 >> 8);
    packet[8+46]=(uint8_t)(gp2 >> 16); packet[8+47]=(uint8_t)(gp2 >> 24);
    memcpy(packet + MacOffset, sender->pending, header);
    memcpy(packet + MacOffset + header + pad, sender->pending + header, n - header);
    memcpy(filter.local, receiver->binding.queue.localMac, 6);
    memcpy(filter.peer, receiver->binding.queue.peerMac, 6);
    filter.channel = channel;
    if (MarcoRxReadAwdlMpdu(5,&filter,packet,MacOffset + mpduBytes,&event) != MarcoAwdlRxIpv6 ||
        event.kind != MarcoAwdlRxIpv6 || event.channel != channel || event.gp2Microseconds != gp2 ||
        memcmp(event.source,filter.peer,6) || memcmp(event.destination,filter.local,6) ||
        event.length != (size_t)length || memcmp(event.body,expectedIpv6,event.length)) return -1;
    return 1;
}

/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include "runtime_rx.h"
#include "awdl_phy.h"

/* Same AW counter and sixteen-slot geometry as AwdlPeerClock. Each slot
 * retains the advertised primary and operating class, independent of what
 * the local board will authorize. Times wrap on the NIC, not on the host. */
enum {
    MarcoPeerSlotUs = 65536,
    MarcoPeerCycleUs = 16 * MarcoPeerSlotUs,
    MarcoPeerActiveCycles = 3,
    MarcoPeerMaxUnannouncedCycles = 8
};
typedef struct MarcoHeardSchedule {
    uint16_t awCounter, downTu;
    uint8_t channels[16], classes[16], directMaster, peerHeight;
    uint8_t topMaster[6], syncPeer[6];
    uint32_t masterMetric, masterCounter;
} MarcoHeardSchedule;
typedef struct MarcoHeardPeer {
    uint64_t generation, seen100ns, lastActive100ns;
    uint32_t gp2;
    uint16_t sequence;
    uint8_t channel, operatingClass;
    MarcoHeardSchedule schedule;
} MarcoHeardPeer;

static inline int MarcoSingleChannelPolicy(const MarcoAwdlPhyPolicy *policy)
{
    unsigned count = 0;
    if (!policy || !policy->generation) return 0;
    if (MarcoAwdlPhyPermitted(policy, 6)) ++count;
    if (MarcoAwdlPhyPermitted(policy, 44)) ++count;
    if (MarcoAwdlPhyPermitted(policy, 149)) ++count;
    return count == 1;
}

static inline void MarcoForgetHeardPeer(MarcoHeardPeer *s, MarcoAwdlRxFilter *f)
{
    memset(s,0,sizeof(*s));
    memset(f->peer,0,sizeof(f->peer));
}

static inline int MarcoHeardPositionMulti(const MarcoHeardSchedule *s, uint32_t elapsed,
    unsigned maxCycles, unsigned *slot, unsigned *leftUs, uint16_t *aw)
{
    uint32_t phase;
    if (!maxCycles || maxCycles > MarcoPeerMaxUnannouncedCycles ||
        elapsed >= (uint32_t)maxCycles * MarcoPeerCycleUs || !s->downTu || s->downTu > 64) return 0;
    phase = (uint32_t)(s->awCounter & 0xfffcu) * 16384u +
        (MarcoPeerSlotUs - (unsigned)s->downTu * 1024u) + elapsed;
    *slot = (phase / MarcoPeerSlotUs) % 16u;
    *leftUs = MarcoPeerSlotUs - phase % MarcoPeerSlotUs;
    *aw = (uint16_t)(phase / 16384u);
    return 1;
}

static inline int MarcoHeardPosition(const MarcoHeardSchedule *s, uint32_t elapsed,
    unsigned *slot, unsigned *leftUs, uint16_t *aw)
{
    return MarcoHeardPositionMulti(s, elapsed, 1u, slot, leftUs, aw);
}

static inline int MarcoHeardSlotMatches(const MarcoHeardSchedule *s, uint32_t elapsed,
    uint8_t ch, uint8_t op)
{
    unsigned slot, left;
    uint16_t aw;
    return ch && op && MarcoHeardPosition(s,elapsed,&slot,&left,&aw) &&
        s->channels[slot]==ch && (s->classes[slot]==op || (ch==149 &&
            (s->classes[slot]==124 || s->classes[slot]==125) && (op==124 || op==125)));
}

/* Only 149/124 and 149/125 denote the identical 20 MHz primary here.
 * Keep the advertised class intact when a peer is selected. */
static inline int MarcoSocialGeometry(uint8_t ch, uint8_t op)
{
    return (ch==6 && op==81) || (ch==44 && (op==115 || op==128)) ||
        (ch==149 && (op==124 || op==125 || op==128));
}

/* The last of sixteen home slots is reserved for RX discovery. Rotate
 * the locally permitted alternatives by cycle, including a second width
 * on the same primary. A 20 MHz 149 uses class 124 for listening. */
static inline unsigned MarcoListenGeometry(const MarcoAwdlPhyPolicy *policy, uint8_t home,
    uint8_t homeOp, uint64_t cycle, uint8_t *target, uint8_t *op)
{
    static const uint8_t option[][2]={{6,81},{44,115},{44,128},{149,124},{149,128}};
    uint8_t permitted[5];
    unsigned i,count=0;
    *target=home; *op=homeOp;
    if (!home || !MarcoAwdlPhyPermittedClass(policy,home,homeOp)) return 0;
    for (i=0;i<sizeof(option)/sizeof(option[0]);++i) {
        if ((option[i][0]==home && (option[i][1]==homeOp || (home==149 && homeOp==125 && option[i][1]==124))) ||
            !MarcoAwdlPhyPermittedClass(policy,option[i][0],option[i][1])) continue;
        permitted[count++]=(uint8_t)i;
    }
    if (count) {
        i=permitted[cycle%count];
        *target=option[i][0]; *op=option[i][1];
    }
    return count;
}

/* Decode Type 0 (Simple: 1 byte channel), Type 1 (Legacy: flags + channel), and
 * Type 3 (OpClass: primary channel + operating class, Wireshark packet-awdl).
 * Empty slots use (0,0) or (0xff,0xff); normalize 2.4 GHz Ch 6 opclasses 81..84. */
static inline int MarcoHeardSlots(const uint8_t *v, size_t n, MarcoHeardSchedule *s)
{
    unsigned end, width, i;
    if (!v || n < 6 || v[0] != 15 || (v[1]!=0 && v[1]!=1 && v[1]!=3) ||
        v[2] || v[3]!=3 || MarcoAx101AliveLe16(v+4)!=0xffffu) return 0;
    width = v[1] == 0 ? 1u : 2u;
    end = 6 + 16 * width;
    if (n < end || n-end > 3) return 0;
    for (i=end; i<n; ++i) if (v[i]) return 0;
    for (i=0; i<16; ++i) {
        uint8_t ch = 0, cl = 0;
        if (v[1] == 0) {
            uint8_t b0 = v[6 + i];
            if (b0 != 0u && b0 != 0xffu) {
                ch = b0;
                cl = ch <= 14u ? 81u : 128u;
            }
        } else if (v[1] == 1) {
            uint8_t b0 = v[6 + 2 * i], b1 = v[7 + 2 * i];
            if (!(b0 == 0xffu && b1 == 0xffu) && b1 != 0u && b1 != 0xffu) {
                ch = b1;
                cl = ch <= 14u ? 81u : 128u;
            }
        } else {
            uint8_t b0 = v[6 + 2 * i], b1 = v[7 + 2 * i];
            if (!(b0 == 0xffu && b1 == 0xffu) && b0 != 0u && b0 != 0xffu) {
                ch = b0;
                cl = (ch == 6u && b1 >= 81u && b1 <= 84u) ? 81u : b1;
            }
        }
        s->channels[i] = ch;
        s->classes[i] = cl;
    }
    return 1;
}

/* RX_MPDU has already checked the BSSID, action OUI, transmitter,
 * destination, subtype and descriptor CRC. Walk all TLVs even once the
 * schedule is found so a truncated or duplicated tail cannot qualify. */
static inline int MarcoHeardAction(const MarcoAwdlRxEvent *f, uint8_t op, MarcoHeardSchedule *s)
{
    const uint8_t *p, *sync=NULL, *table=NULL, *electV1=NULL, *election=NULL;
    size_t left, syncSize=0, tableSize=0;
    unsigned version=0;
    memset(s,0,sizeof(*s));
    if (f->kind != MarcoAwdlRxAction || f->length < 16 || f->length > 2304) return 0;
    p=f->body+16; left=f->length-16;
    while (left>=3) {
        unsigned tag=p[0], n=MarcoAx101AliveLe16(p+1);
        p+=3; left-=3;
        if (n>left) return 0;
        if (tag==4) {
            if (sync || n<33) return 0;
            sync=p; syncSize=n;
        } else if (tag==5) {
            if (electV1 || n<21) return 0;
            electV1=p;
        } else if (tag==18) {
            if (table || !n) return 0;
            table=p; tableSize=n;
        } else if (tag==24) {
            if (election || n<40) return 0;
            election=p;
        } else if (tag==21) {
            if (version || n<2 || n>8 || !p[0] || !p[1]) return 0;
            version=1;
        }
        p+=n; left-=n;
    }
    while (left) { if (*p++) return 0; --left; }
    if (!sync || (f->body[6]==3 && !version) || MarcoAx101AliveLe16(sync+5)!=16 || sync[27]!=4) return 0;
    if (syncSize>33 && !MarcoHeardSlots(sync+33,syncSize-33,s)) return 0;
    if (table && !MarcoHeardSlots(table,tableSize,s)) return 0;
    s->awCounter=MarcoAx101AliveLe16(sync+29); s->downTu=MarcoAx101AliveLe16(sync+1);
    if (election && version) {
        uint32_t peerHeight = MarcoAx101AliveLe32(election + 16);
        const uint8_t *topMaster = election;
        const uint8_t *syncAddr = election + 6;
        static const uint8_t zero[6] = {0};
        if (!(topMaster[0] & 1u) && memcmp(topMaster, zero, 6) != 0 &&
            !(syncAddr[0] & 1u) && memcmp(syncAddr, zero, 6) != 0 &&
            !memcmp(sync + 21, topMaster, 6) && peerHeight < 10u &&
            (peerHeight != 0u || (!memcmp(topMaster, f->source, 6) && !memcmp(syncAddr, f->source, 6)))) {
            memcpy(s->topMaster, topMaster, 6);
            memcpy(s->syncPeer, syncAddr, 6);
            s->peerHeight = (uint8_t)peerHeight;
            s->masterMetric = MarcoAx101AliveLe32(election + 20);
            s->masterCounter = MarcoAx101AliveLe32(election + 12);
            s->directMaster = 1;
        }
    } else if (electV1 && version) {
        uint8_t peerHeight = electV1[3];
        const uint8_t *topMaster = electV1 + 5;
        static const uint8_t zero[6] = {0};
        if (!(topMaster[0] & 1u) && memcmp(topMaster, zero, 6) != 0 &&
            !memcmp(sync + 21, topMaster, 6) && peerHeight < 10u &&
            (peerHeight != 0u || !memcmp(topMaster, f->source, 6))) {
            memcpy(s->topMaster, topMaster, 6);
            memcpy(s->syncPeer, f->source, 6);
            s->peerHeight = peerHeight;
            s->masterMetric = MarcoAx101AliveLe32(electV1 + 11);
            s->masterCounter = 0;
            s->directMaster = 1;
        }
    }
    return MarcoHeardSlotMatches(s,0,f->channel,op);
}

static inline int MarcoHeardScheduleActive(const MarcoHeardPeer *s, uint64_t gen,
    uint64_t now, unsigned maxCycles)
{
    return gen && gen == s->generation && now >= s->seen100ns &&
        maxCycles && maxCycles <= MarcoPeerMaxUnannouncedCycles &&
        now - s->seen100ns < (uint64_t)maxCycles * (uint64_t)MarcoPeerCycleUs * 10u;
}

static inline int MarcoHeardCurrent(const MarcoHeardPeer *s, uint64_t gen, uint64_t now)
{
    return gen && gen == s->generation && now >= s->seen100ns &&
        now - s->seen100ns < 10u * (uint64_t)MarcoPeerCycleUs;
}

/* Separate peer liveness from the ~1.05s schedule prediction horizon:
 * an unconnected passerby expires after 1 cycle, whereas an active port
 * connection stays alive across brief missed announcements (up to 3 cycles
 * since last valid traffic/announcement, bounded by 8 cycles since last MIF)
 * while pausing schedule-dependent TX until a fresh announcement arrives. */
static inline int MarcoHeardPeerAlive(const MarcoHeardPeer *s, uint64_t gen,
    uint64_t now, int hasActivePort)
{
    uint64_t last;
    if (!hasActivePort) return MarcoHeardCurrent(s, gen, now);
    if (!s || !gen || gen != s->generation || now < s->seen100ns) return 0;
    last = s->lastActive100ns >= s->seen100ns ? s->lastActive100ns : s->seen100ns;
    if (now < last) return 0;
    return now - last < (uint64_t)MarcoPeerActiveCycles * 10u * (uint64_t)MarcoPeerCycleUs &&
        now - s->seen100ns < (uint64_t)MarcoPeerMaxUnannouncedCycles * 10u * (uint64_t)MarcoPeerCycleUs;
}

static inline void MarcoRefreshHeardPeerActivity(MarcoHeardPeer *s, uint64_t gen, uint64_t now)
{
    if (s && gen && s->generation == gen && now != UINT64_MAX && now > s->lastActive100ns)
        s->lastActive100ns = now;
}

/* First versioned MIF selects a single sender. Later frames must advance
 * both the 12-bit 802.11 sequence (within a slot) and NIC's 32-bit receive
 * clock (rollover permitted). A retry or stale notification cannot extend its
 * horizon. When an active port survives a >1-cycle announcement gap, a fresh
 * MIF from the same peer resynchronizes the schedule without dropping the port. */
static inline int MarcoObserveHeardPeerAt(MarcoHeardPeer *s, MarcoAwdlRxFilter *filter,
    const MarcoAwdlRxEvent *f, uint64_t generation, uint64_t airborne100ns,
    uint64_t evalNow100ns, uint8_t op, int hasActivePort)
{
    MarcoHeardSchedule schedule;
    uint64_t livenessNow = evalNow100ns >= airborne100ns ? evalNow100ns : airborne100ns;
    if (!generation || f->channel != filter->channel || !MarcoHeardAction(f, op, &schedule)) return 0;
    if (s->generation) {
        unsigned step = ((unsigned)f->sequence - s->sequence) & 0xfffu;
        uint32_t delta = f->gp2Microseconds - s->gp2;
        if (memcmp(f->source, filter->peer, 6) ||
            airborne100ns < s->seen100ns ||
            !MarcoHeardPeerAlive(s, generation, livenessNow, hasActivePort) ||
            !delta || delta >= 0x80000000u ||
            (delta < MarcoPeerSlotUs && (!step || step >= 0x800u)) ||
            (delta >= MarcoPeerCycleUs && !hasActivePort && f->body[6] != 3)) return 0;
    } else if (f->body[6] != 3) return 0;
    if (schedule.directMaster &&
        (!memcmp(schedule.topMaster, filter->local, 6) ||
         !memcmp(schedule.syncPeer, filter->local, 6) ||
         schedule.masterMetric < 60u ||
         (schedule.masterMetric == 60u && !schedule.masterCounter &&
          (schedule.peerHeight > 0u || memcmp(schedule.topMaster, filter->local, 6) < 0))))
        schedule.directMaster = 0;
    s->generation = generation;
    s->seen100ns = airborne100ns;
    if (airborne100ns > s->lastActive100ns) s->lastActive100ns = airborne100ns;
    s->gp2 = f->gp2Microseconds;
    s->sequence = f->sequence;
    s->channel = f->channel;
    s->operatingClass = op;
    s->schedule = schedule;
    if (f->channel == 149) {
        unsigned slot, left;
        uint16_t aw;
        if (MarcoHeardPosition(&schedule, 0, &slot, &left, &aw))
            s->operatingClass = schedule.classes[slot];
    }
    memcpy(filter->peer, f->source, 6);
    return 1;
}

static inline int MarcoObserveHeardPeerEx(MarcoHeardPeer *s, MarcoAwdlRxFilter *filter,
    const MarcoAwdlRxEvent *f, uint64_t generation, uint64_t now, uint8_t op, int hasActivePort)
{
    return MarcoObserveHeardPeerAt(s, filter, f, generation, now, now, op, hasActivePort);
}

static inline int MarcoObserveHeardPeer(MarcoHeardPeer *s, MarcoAwdlRxFilter *filter,
    const MarcoAwdlRxEvent *f, uint64_t generation, uint64_t now, uint8_t op)
{
    return MarcoObserveHeardPeerEx(s, filter, f, generation, now, op, 0);
}

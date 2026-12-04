/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include "awdl_peer.h"

/* Fixed internal stations on firmware link zero. Intel v6.12 mvm/mld-sta.c,
 * mvm/tx.c, mvm/utils.c, fw/api/{mac-cfg,rs,datapath,tx}.h. Management uses
 * STATION_TYPE_BCAST_MGMT / TID 15; group data uses STATION_TYPE_MCAST / TID 0.
 * The pinned image advertises explicit MFP (capability 114). Reserve these
 * resources for the current boot. An uncertain response requires radio stop. */
typedef enum MarcoDiscoveryType { MarcoDiscoveryMgmt = 1, MarcoDiscoveryGroup = 2 } MarcoDiscoveryType;
typedef struct MarcoDiscoveryGrant {
    uint64_t generation, allocation;
    uint8_t stationId, kind, tid, sequence, stage, txAntenna, local[6];
    uint16_t queue, pointer;
} MarcoDiscoveryGrant;

static inline int MarcoDiscoveryStartVerified(MarcoDiscoveryGrant *s, MarcoPeerRadio *r,
    MarcoDiscoveryType kind, uint8_t seq, MarcoPeerCommand *cmd, int listener)
{
    uint8_t station, *b;
    if (!s || s->stage || !r || !cmd || !r->nvmRead || !r->linkReady ||
        (listener && kind != MarcoDiscoveryMgmt) ||
        !r->generation || r->lastAllocation == UINT64_MAX || !(r->queueMask[0] & 1u) ||
        !MarcoPeerUnicastMac(r->local) || !r->txChains || (r->txChains & ~3u) ||
        (kind != MarcoDiscoveryMgmt && kind != MarcoDiscoveryGroup)) return 0;
    station = kind == MarcoDiscoveryMgmt ? 2 : 3;
    if (r->stationMask & (1u << station)) return 0;
    memset(cmd, 0, sizeof(*cmd)); memset(s, 0, sizeof(*s));
    s->generation = r->generation; s->allocation = ++r->lastAllocation;
    s->stage = 1; s->sequence = seq; s->kind = (uint8_t)kind;
    s->stationId = station; s->tid = kind == MarcoDiscoveryMgmt ? 15 : 0;
    s->txAntenna = (r->txChains & 1u) ? 1 : 2;
    memcpy(s->local, r->local, 6); r->stationMask |= 1u << station;
    cmd->wire[0] = 0x0a; cmd->wire[1] = 3; cmd->wire[2] = seq; cmd->wire[4] = 96;
    b = cmd->wire + 8; b[0] = station; b[24] = (uint8_t)kind;
    if (kind == MarcoDiscoveryMgmt) {
        /* Intel mld_add_snif_sta passes NULL peer addr for a listener. */
        if (!listener) memset(b + 8, 255, 6);
        b[36] = 1;
    }
    else b[8] = 3; /* fixed MLD multicast station marker 03:00:00:00:00:00 */
    memcpy(b + 16, b + 8, 6); cmd->length = 104;
    return 1;
}

static inline int MarcoDiscoveryStart(MarcoDiscoveryGrant *s, MarcoPeerRadio *r,
    const MarcoAx101FirmwareLayout *fw, MarcoDiscoveryType kind, uint8_t seq, MarcoPeerCommand *cmd)
{
    return MarcoPeerSupports(fw) && MarcoDiscoveryStartVerified(s,r,kind,seq,cmd,0);
}

static inline int MarcoDiscoveryOwned(const MarcoDiscoveryGrant *s, const MarcoPeerRadio *r)
{
    return s && r && s->generation && s->allocation && s->generation == r->generation &&
        ((s->kind == MarcoDiscoveryMgmt && s->stationId == 2 && s->tid == 15) ||
         (s->kind == MarcoDiscoveryGroup && s->stationId == 3 && !s->tid)) &&
        (r->stationMask & (1u << s->stationId)) && !memcmp(s->local, r->local, 6) &&
        (r->txChains & s->txAntenna) && r->nvmRead && r->linkReady;
}

typedef enum MarcoDiscoveryDiagReason {
    MarcoDiscDiagNone = 0,
    MarcoDiscDiagFwErrorNotif = 1,
    MarcoDiscDiagMalformedReply = 2,
    MarcoDiscDiagFwFlagsOrStatus = 3,
    MarcoDiscDiagQueueOutOfRange = 4,
    MarcoDiscDiagQueueInUse = 5
} MarcoDiscoveryDiagReason;

typedef struct MarcoDiscoveryReplyDiag {
    uint8_t grantStageBefore;
    uint8_t reason;
    uint16_t replyPayloadBytes;
    uint16_t queueNumber;
    uint16_t queueFlags;
    uint16_t queueWritePtr;
    uint16_t queueReserved;
} MarcoDiscoveryReplyDiag;

/* Only the transport supplies DMA mappings and q0 replies. A nonmatching
 * sequence belongs to another waiter. A matching malformed response faults. */
static inline int MarcoDiscoveryCompleteDiag(MarcoDiscoveryGrant *s, MarcoPeerRadio *r,
    const uint8_t *rx, size_t n, MarcoDiscoveryReplyDiag *diag)
{
    uint32_t flags, length;
    uint16_t q;
    if (diag) memset(diag, 0, sizeof(*diag));
    if (!MarcoDiscoveryOwned(s, r) || (s->stage != 1 && s->stage != 3) ||
        !rx || n < 8) return 0;
    if (diag) diag->grantStageBefore = s->stage;
    flags = MarcoAx101AliveLe32(rx);
    if (flags == 0x55550000u || (flags & 0x003f0000u)) return 0;
    length = flags & 0x3fffu;
    if (diag && length >= 4u && length <= n - 4u)
        diag->replyPayloadBytes = (uint16_t)(length - 4u);
    if ((rx[7] & 0x80) && rx[4] == 2 && rx[5] <= 1 && length >= 4 && length <= n - 4) {
        if (diag) diag->reason = MarcoDiscDiagFwErrorNotif;
        s->stage = 5; return -1;
    }
    if (MarcoAx101AliveLe16(rx + 6) != s->sequence) return 0;
    if (length < 4 || length > n - 4) {
        if (diag) diag->reason = MarcoDiscDiagMalformedReply;
        s->stage = 5; return -1;
    }
    if (s->stage == 1) {
        if (rx[4] != 0x0a || rx[5] != 3 || (length != 4 && (length != 8 || n < 12))) {
            if (diag) diag->reason = MarcoDiscDiagMalformedReply;
            s->stage = 5; return -1;
        }
        if (length == 8 && MarcoAx101AliveLe32(rx + 8) != 0u) {
            if (diag) diag->reason = MarcoDiscDiagFwFlagsOrStatus;
            s->stage = 5; return -1;
        }
        s->stage = 2; return 1;
    }
    if (s->stage == 3 && rx[4] == 0x17 && rx[5] == 5) {
        if (diag && n >= 10) diag->queueNumber = MarcoAx101AliveLe16(rx + 8);
        if (diag && n >= 12) diag->queueFlags = MarcoAx101AliveLe16(rx + 10);
        if (diag && n >= 14) diag->queueWritePtr = MarcoAx101AliveLe16(rx + 12);
        if (diag && n >= 16) diag->queueReserved = MarcoAx101AliveLe16(rx + 14);
        if (length != 12 || n < 16) {
            if (diag) diag->reason = MarcoDiscDiagMalformedReply;
            s->stage = 5; return -1;
        }
        /* Firmware TX_QUEUE_CFG_RSP_API_S_VER_2 sets bit 0 (TX_QUEUE_CFG_ENABLE_QUEUE = 1)
         * when confirming an allocated TVQM queue; reject any other flag bits. */
        if ((MarcoAx101AliveLe16(rx + 10) & ~1u) != 0u) {
            if (diag) diag->reason = MarcoDiscDiagFwFlagsOrStatus;
            s->stage = 5; return -1;
        }
        q = MarcoAx101AliveLe16(rx + 8);
        if (!MarcoTxDataQueue(q)) {
            if (diag) diag->reason = MarcoDiscDiagQueueOutOfRange;
            s->stage = 5; return -1;
        }
        if (!MarcoReserveDataQueue(r->queueMask, q)) {
            if (diag) diag->reason = MarcoDiscDiagQueueInUse;
            s->stage = 5; return -1;
        }
        s->queue = q; s->pointer = MarcoAx101AliveLe16(rx + 12);
        s->stage = 4; return 1;
    }
    if (diag) diag->reason = MarcoDiscDiagMalformedReply;
    s->stage = 5; return -1;
}

static inline int MarcoDiscoveryComplete(MarcoDiscoveryGrant *s, MarcoPeerRadio *r, const uint8_t *rx, size_t n)
{
    return MarcoDiscoveryCompleteDiag(s, r, rx, n, NULL);
}

static inline int MarcoDiscoveryAllocateCore(MarcoDiscoveryGrant *s, const MarcoPeerRadio *r,
    const MarcoPeerDmaMap *map, uint8_t seq, MarcoPeerCommand *cmd,
    int (*ringsOk)(const MarcoPeerDmaMap *, unsigned))
{
    uint8_t *b;
    if (!cmd || !MarcoDiscoveryOwned(s, r) || s->stage != 2 || seq == s->sequence ||
        !ringsOk(map, s->kind == MarcoDiscoveryMgmt ? MarcoMgmtRingDepth : MarcoGroupRingDepth)) return 0;
    memset(cmd, 0, sizeof(*cmd)); cmd->wire[0] = 0x17; cmd->wire[1] = 5;
    cmd->wire[2] = seq; cmd->wire[4] = 36; b = cmd->wire + 8;
    b[4] = (uint8_t)(1u << s->stationId); b[8] = s->tid;
    b[16] = (uint8_t)(s->kind == MarcoDiscoveryMgmt ? MarcoMgmtCbSize : MarcoGroupCbSize);
    MarcoPeerLe64(b + 20, map->byteCount); MarcoPeerLe64(b + 28, map->tfd);
    cmd->length = 44; s->stage = 3; s->sequence = seq;
    return 1;
}

static inline int MarcoDiscoveryAllocate(MarcoDiscoveryGrant *s, const MarcoPeerRadio *r,
    const MarcoPeerDmaMap *map, uint8_t seq, MarcoPeerCommand *cmd)
{
    return MarcoDiscoveryAllocateCore(s, r, map, seq, cmd, MarcoPeerSeparateRingsOfDepth);
}

static inline int MarcoDiscoveryAllocate64(MarcoDiscoveryGrant *s, const MarcoPeerRadio *r,
    const MarcoPeerDmaMap *map, uint8_t seq, MarcoPeerCommand *cmd)
{
    return MarcoDiscoveryAllocateCore(s, r, map, seq, cmd, MarcoPeerSeparateRingsOfDepth64);
}

static inline const uint8_t *MarcoDiscoveryTag(const uint8_t **cursor, size_t *left,
    uint8_t id, size_t n)
{
    const uint8_t *p = *cursor;
    if (*left < n + 3 || p[0] != id || MarcoAx101AliveLe16(p + 1) != n) return NULL;
    *left -= n + 3; *cursor += n + 3; return p + 3;
}

static inline int MarcoDiscoveryAction(const uint8_t *p, size_t n, const uint8_t mac[6],
    uint8_t ch, uint8_t op, uint32_t now, const MarcoAwdlPhyPolicy *policy, const uint8_t peer[6])
{
    static const uint8_t magic[6] = {127,0,23,242,8,16};
    const uint8_t *sync, *elect, *list, *v2, *path, *tag, *master;
    uint8_t subtype, height; unsigned i, active = 0, down;
    const uint8_t zero[16] = {0};
    if (n < 16 || memcmp(p, magic, 6) || ((subtype = p[6]) != 0 && subtype != 3) ||
        p[7] || MarcoAx101AliveLe32(p + 8) != now || memcmp(p + 8, p + 12, 4)) return 0;
    p += 16; n -= 16;
    sync = MarcoDiscoveryTag(&p, &n, 4, 73); elect = MarcoDiscoveryTag(&p, &n, 5, 21);
    list = MarcoDiscoveryTag(&p, &n, 18, 41); v2 = MarcoDiscoveryTag(&p, &n, 24, 40);
    tag = MarcoDiscoveryTag(&p, &n, 6, 9);
    if (!sync || !elect || !list || !v2 || !tag || memcmp(tag, zero, 3)) return 0;
    if (memcmp(tag + 3, zero, 6) != 0 &&
        !(tag[3] == 1u && tag[4] == 0u &&
          tag[5] == 0xffu && tag[6] == 0xffu && tag[7] == 0xffu && tag[8] == 0xffu))
        return 0;
    down = MarcoAx101AliveLe16(sync + 1); master = sync + 21; height = elect[3];
    if (sync[0] != ch || sync[3] != ch || sync[4] || !down || down > 64 ||
        MarcoAx101AliveLe16(sync + 5) != 16 || MarcoAx101AliveLe16(sync + 7) != 110 ||
        MarcoAx101AliveLe16(sync + 9) != 0x1800 || MarcoAx101AliveLe16(sync + 11) != 16 ||
        MarcoAx101AliveLe16(sync + 13) != 16 || MarcoAx101AliveLe16(sync + 15) != (down > 48 ? down - 48 : 0) ||
        MarcoAx101AliveLe32(sync + 17) != 0x03030303 || !MarcoPeerUnicastMac(master) ||
        sync[27] != 4 || sync[28] || memcmp(sync + 29, sync + 31, 2) || sync[71] || sync[72] ||
        memcmp(sync + 33, list, 38) || memcmp(list + 38, zero, 3) || list[0] != 15 || list[1] != 3 ||
        list[2] || list[3] != 3 || MarcoAx101AliveLe16(list + 4) != 0xffff) return 0;
    for (i = 0; i < 16; ++i) {
        if (!list[6 + i*2] && !list[7 + i*2]) continue;
        if (list[6 + i*2] != ch || list[7 + i*2] != op) {
            uint8_t number=list[6+i*2], cls=list[7+i*2];
            if (height < 1u || height > 10u || !peer || memcmp(v2 + 6, peer, 6) ||
                (number!=6 && number!=44 && number!=149) ||
                !MarcoAwdlPhyPermittedClass(policy,number,cls)) return 0;
        }
        ++active;
    }
    /* A local master may reserve only the last slot for passive social-channel
     * discovery. It cannot send an announcement from that unavailable slot. */
    if (!height && active != 16 && (active != 15 || list[6 + 2*15] ||
        ((MarcoAx101AliveLe16(sync + 29) / 4u) % 16u) == 15)) return 0;
    i=(MarcoAx101AliveLe16(sync+29)/4u)%16u;
    if (list[6+2*i]!=ch || list[7+2*i]!=op) return 0;
    if (!active || height > 10u || (!height && memcmp(master, mac, 6)) ||
        (height && (!peer || !MarcoPeerUnicastMac(peer) || !memcmp(peer, mac, 6) ||
                    !memcmp(master, mac, 6) || memcmp(v2 + 6, peer, 6))) ||
        (!height && memcmp(v2 + 6, master, 6)) ||
        memcmp(elect, zero, 3) || elect[4] ||
        memcmp(elect + 5, master, 6) || MarcoAx101AliveLe32(elect + 15) != 60 ||
        memcmp(elect + 19, zero, 2) || memcmp(v2, master, 6) ||
        MarcoAx101AliveLe32(v2 + 16) != height || memcmp(v2 + 20, elect + 11, 8) ||
        memcmp(v2 + 28, zero, 12)) return 0;
    int hasHtCap = 0;
    if (n >= 11 && p[0] == 7) {
        static const uint8_t htCap[8] = { 0x00, 0x00, 0xce, 0x11, 0x1b, 0xff, 0x00, 0x00 };
        tag = MarcoDiscoveryTag(&p, &n, 7, 8);
        if (!tag || memcmp(tag, htCap, 8)) return 0;
        hasHtCap = 1;
    }
    if (subtype == 3) {
        size_t len;
        if (n < 8 || p[0] != 16) return 0;
        len = MarcoAx101AliveLe16(p + 1);
        if (len < 5 || len > 67 || !(tag = MarcoDiscoveryTag(&p, &n, 16, len)) ||
            tag[0] != 3 || tag[1] != len - 4 || tag[len - 2] != 0xc0 || tag[len - 1] != 12 ||
            tag[2] == '-' || tag[len - 3] == '-') return 0;
        for (i = 2; i < len - 2; ++i)
            if (!(tag[i] >= 'a' && tag[i] <= 'z') && !(tag[i] >= 'A' && tag[i] <= 'Z') &&
                !(tag[i] >= '0' && tag[i] <= '9') && tag[i] != '-') return 0;
    }
    if (hasHtCap) {
        uint16_t pathCc, socialBits, reqBit;
        path = MarcoDiscoveryTag(&p, &n, 12, 15); tag = MarcoDiscoveryTag(&p, &n, 21, 2);
        if (!path || !tag || n || MarcoAx101AliveLe16(path) != 0x8f24) return 0;
        pathCc = (uint16_t)(((uint16_t)path[2] << 8) | path[3]);
        socialBits = MarcoAx101AliveLe16(path + 5);
        reqBit = (uint16_t)(ch == 6 ? 1u : ch == 44 ? 2u : 4u);
        return (pathCc == 0x5830u ||
                ((path[2] >= 'A' && path[2] <= 'Z') && (path[3] >= 'A' && path[3] <= 'Z'))) &&
            path[4] == 0 && (socialBits & ~7u) == 0u && (socialBits & reqBit) != 0u &&
            !memcmp(path + 7, mac, 6) && path[13] == 0 && path[14] == 0 &&
            tag[0] == 0x34 && tag[1] == 1;
    }
    path = MarcoDiscoveryTag(&p, &n, 12, 10); tag = MarcoDiscoveryTag(&p, &n, 21, 2);
    return path && tag && !n && MarcoAx101AliveLe16(path) == 0x204 &&
        MarcoAx101AliveLe16(path + 2) == (ch == 6 ? 1 : ch == 44 ? 2 : 4) &&
        !memcmp(path + 4, mac, 6) && tag[0] == 0x34 && tag[1] == 1;
}

static inline unsigned MarcoDiscoveryBe16(const uint8_t *p) { return ((unsigned)p[0] << 8) | p[1]; }

/* RFC 1035 names, with bounded backward compression. Only our three owner
 * shapes, PTR, SRV, TXT flags and the local EUI-64 AAAA are admissible. */
static inline int MarcoDiscoveryName(const uint8_t *dns, size_t size, size_t *at, char out[96])
{
    size_t pos = *at, used = 0; unsigned jumps = 0; int followed = 0;
    while (pos < size) {
        unsigned len = dns[pos++];
        if (!len) { if (!followed) *at = pos; out[used] = 0; return used != 0; }
        if ((len & 0xc0u) == 0xc0u) {
            unsigned off;
            if (pos >= size || ++jumps > 12) return 0;
            off = ((len & 63u) << 8) | dns[pos++];
            if (off < 12 || off >= pos-2) return 0;
            if (!followed) *at = pos;
            followed = 1; pos = off; continue;
        }
        if (len > 63 || len > size-pos || used+len+1 >= 96) return 0;
        if (used) out[used++] = '.';
        while (len--) {
            uint8_t c = dns[pos++];
            if (c >= 'A' && c <= 'Z') c = (uint8_t)(c + ('a'-'A'));
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_')) return 0;
            out[used++] = (char)c;
        }
    }
    return 0;
}

static inline int MarcoDiscoveryNameKind(const char *name)
{
    size_t i;
    if (!strcmp(name,"_airdrop._tcp.local")) return 1;
    if (!strcmp(name,"marcodrop.local")) return 3;
    if (strlen(name) != 12 + sizeof("._airdrop._tcp.local") - 1 || strcmp(name + 12,"._airdrop._tcp.local")) return 0;
    for (i=0;i<12;++i) if (!(name[i]>='a' && name[i]<='f') && !(name[i]>='0' && name[i]<='9')) return 0;
    return 2;
}

static inline int MarcoDiscoveryMdns(const uint8_t *p, size_t n, const uint8_t local[6])
{
    size_t pos=12, end; unsigned questions, total, i, type, cls, len, flags;
    char name[96];
    if (n<12 || n>1452 || MarcoDiscoveryBe16(p)) return 0;
    flags=MarcoDiscoveryBe16(p+2); if (flags!=0 && flags!=0x8400) return 0;
    questions=MarcoDiscoveryBe16(p+4);
    total=questions+MarcoDiscoveryBe16(p+6)+MarcoDiscoveryBe16(p+8)+MarcoDiscoveryBe16(p+10);
    if (!total || total>12) return 0;
    for (i=0;i<total;++i) {
        int kind;
        if (!MarcoDiscoveryName(p,n,&pos,name) || pos+4>n || !(kind=MarcoDiscoveryNameKind(name))) return 0;
        type=MarcoDiscoveryBe16(p+pos); cls=MarcoDiscoveryBe16(p+pos+2)&0x7fffu; pos+=4;
        if (cls!=1 || !((type==12 && kind==1) || ((type==16 || type==33) && kind==2) ||
            (type==28 && kind==3) || (type==255 && i<questions))) return 0;
        if (i<questions) continue;
        if (pos+6>n) return 0;
        len=MarcoDiscoveryBe16(p+pos+4); pos+=6;
        if (len>n-pos) return 0;
        end=pos+len;
        if (type==28) {
            if (len!=16 || !MarcoAwdlTxEndpoint(p+pos,local)) return 0;
        } else if (type==16) {
            if (len!=10 || p[pos]!=9 || memcmp(p+pos+1,"flags=142",9)) return 0;
        } else {
            if (type==33) {
                if (len<7 || MarcoAx101AliveLe32(p+pos) || MarcoDiscoveryBe16(p+pos+4)!=8773) return 0;
                pos+=6;
            }
            if (!MarcoDiscoveryName(p,n,&pos,name) || pos!=end || MarcoDiscoveryNameKind(name)!=(type==12?2:3)) return 0;
        }
        pos=end;
    }
    return pos==n;
}

static inline uint16_t MarcoDiscoveryChecksum(const uint8_t *ip, unsigned len)
{
    uint32_t sum = (uint32_t)len + ip[6]; unsigned i;
    for (i=8; i<40; i+=2) sum+=MarcoDiscoveryBe16(ip+i);
    for (i=0; i+1<len; i+=2) sum+=MarcoDiscoveryBe16(ip+40+i);
    if (i<len) sum+=(uint32_t)ip[40+i]<<8;
    while (sum>>16) sum=(sum&0xffffu)+(sum>>16);
    return (uint16_t)~sum;
}

static inline int MarcoDiscoveryMulticast(const uint8_t *frame, size_t n, const uint8_t local[6], const uint8_t peer[6])
{
    static const uint8_t prefix[]={0xaa,0xaa,3,0,23,242,8,0,3,4};
    static const uint8_t mdns[]={255,2,0,0,0,0,0,0,0,0,0,0,0,0,0,251};
    static const uint8_t solicited[]={255,2,0,0,0,0,0,0,0,0,0,1,255};
    const uint8_t *ip, *payload; unsigned len;
    if (n<88 || frame[0]!=8 || frame[4]!=0x33 || frame[5]!=0x33 ||
        memcmp(frame+24,prefix,10) || frame[36] || frame[37] || MarcoDiscoveryBe16(frame+38)!=0x86dd) return 0;
    ip=frame+40; len=MarcoDiscoveryBe16(ip+4); payload=ip+40;
    if ((ip[0]>>4)!=6 || n-80!=len || ip[7]!=255 || !MarcoAwdlTxEndpoint(ip+8,local) ||
        memcmp(frame+6,ip+36,4) || MarcoDiscoveryChecksum(ip,len)) return 0;
    if (ip[6]==17 && !memcmp(ip+24,mdns,16))
        return len>=20 && MarcoDiscoveryBe16(payload)==5353 && MarcoDiscoveryBe16(payload+2)==5353 &&
            MarcoDiscoveryBe16(payload+4)==len && MarcoDiscoveryBe16(payload+6)!=0 &&
            MarcoDiscoveryMdns(payload+8,len-8,local);
    /* Neighbor solicitation only for this selected peer. Optional source
     * link-layer address must be our MAC; do not admit router adverts. */
    return ip[6]==58 && peer && MarcoPeerUnicastMac(peer) && !memcmp(ip+24,solicited,13) &&
        !memcmp(ip+37,peer+3,3) && (len==24 || len==32) && payload[0]==135 && !payload[1] &&
        !MarcoAx101AliveLe32(payload+4) && MarcoAwdlTxEndpoint(payload+8,peer) &&
        (len==24 || (payload[24]==1 && payload[25]==1 && !memcmp(payload+26,local,6)));
}

static inline int MarcoDiscoveryPrepare(const MarcoDiscoveryGrant *s, const MarcoPeerRadio *radio,
    const MarcoAwdlPhyState *phy, const MarcoAwdlPhyPolicy *policy, uint8_t ch, uint8_t op,
    uint64_t now, uint64_t deadline, const uint8_t peer[6], const uint8_t *frame, size_t n, MarcoAwdlPreparedTx *tx)
{
    static const uint8_t bss[] = {0,0x25,0,0xff,0x94,0x73};
    static const uint8_t broadcast[] = {255,255,255,255,255,255};
    if (!tx) return 0;
    memset(tx, 0, sizeof(*tx));
    if (!MarcoDiscoveryOwned(s, radio) || s->stage != 4 || !MarcoHasDataQueue(radio->queueMask,s->queue) || !policy || radio->generation != policy->generation ||
        !phy || phy->waiting || !MarcoAwdlPhyCanUseClass(phy, policy, ch, op) ||
        (ch != 6 && ch != 44 && ch != 149) || !frame || n < 40 || n > 24 + sizeof(tx->body) ||
        frame[1] || frame[2] || frame[3] || memcmp(frame + 10, s->local, 6) || memcmp(frame + 16, bss, 6) ||
        (frame[22] & 15u) || deadline <= now) return 0;
    if (s->kind == MarcoDiscoveryMgmt) {
        if (frame[0] != 0xd0 || memcmp(frame + 4, broadcast, 6) || deadline - now > 2048 ||
            !MarcoDiscoveryAction(frame + 24, n - 24, s->local, ch, op, (uint32_t)now,policy,peer)) return 0;
    } else if (deadline-now>65536 || !MarcoDiscoveryMulticast(frame,n,s->local,peer)) return 0;
    /* TX_CMD v10: fixed legacy 6M OFDM index zero on the primary,
     * with one actual NVM-permitted antenna, no encryption or checksum offload. */
    tx->ringDepth = (uint16_t)(s->kind == MarcoDiscoveryMgmt ? MarcoMgmtRingDepth : MarcoGroupRingDepth);
    tx->command[0] = 0x1c; tx->command[2] = (uint8_t)(s->pointer & (tx->ringDepth - 1u)); tx->command[3] = MarcoTxHeaderQueue(s->queue);
    tx->command[4] = (uint8_t)n; tx->command[5] = (uint8_t)(n >> 8); tx->command[6] = 3;
    tx->command[9] = 12; tx->command[21] = (uint8_t)(1u | (s->txAntenna << 6));
    memcpy(tx->command + 32, frame, 24); memcpy(tx->body, frame + 24, n - 24);
    tx->tb0Length = 20; tx->tb1Length = 36; tx->tb2Length = (uint16_t)(n - 24);
    tx->generation = s->generation; tx->allocationGeneration = s->allocation;
    tx->writePointer = s->pointer; tx->queueId = s->queue;
    tx->stationId = s->stationId; tx->preparedAtUs = now; tx->deadlineUs = deadline;
    tx->operatingClass = op; tx->channel = ch;
    return 1;
}

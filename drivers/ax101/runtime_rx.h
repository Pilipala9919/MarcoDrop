/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include "rx_format.h"

/* Linux v6.12 fw/api/rx.h: iwl_rx_mpdu_desc and its v3 tail, used by
 * RX_MPDU v5 for the AX210 family (mvm/rxmq.c, iwl_mvm_rx_mpdu_mq).
 * Descriptor offsets start at mpdu_len, after the transport/command header.
 * PSF/MIF and IPv6 are the only traffic this peer link can deliver. */
typedef enum MarcoAwdlRxKind { MarcoAwdlRxDrop, MarcoAwdlRxAction, MarcoAwdlRxIpv6 } MarcoAwdlRxKind;
typedef struct MarcoAwdlRxFilter {
    uint8_t local[6], peer[6], channel; /* zero peer selects announcement-only discovery */
} MarcoAwdlRxFilter;
typedef struct MarcoAwdlRxEvent {
    MarcoAwdlRxKind kind;
    uint16_t sequence;
    uint8_t channel, source[6], destination[6];
    uint32_t gp2Microseconds; /* adapter counter, wraps; not a host timestamp */
    const uint8_t *body;
    size_t length;
} MarcoAwdlRxEvent;
/* Body points into this completed buffer and expires upon callback return. */
typedef void (*MarcoAwdlRxConsumer)(void *context, const MarcoAwdlRxEvent *event);

static inline int MarcoAwdlStationAddress(const uint8_t *mac)
{
    static const uint8_t zero[6] = {0};
    return !(mac[0] & 1u) && memcmp(mac, zero, 6) != 0;
}

static inline int MarcoAwdlRxFilterValid(const MarcoAwdlRxFilter *f)
{
    static const uint8_t zero[6] = {0};
    return f && f->channel && MarcoAwdlStationAddress(f->local) &&
        (!memcmp(f->peer, zero, 6) || MarcoAwdlStationAddress(f->peer)) && memcmp(f->local, f->peer, 6);
}

static inline int MarcoAwdlIsLinkLocal(const uint8_t *ip)
{
    return ip[0] == 0xfe && (ip[1] & 0xc0u) == 0x80;
}

/* The short data header ends in two zero bytes, the long variant has two
 * bounding option TLVs of type 3. See Wireshark packet-awdl.c and AwdlData.cs. */
static inline int MarcoAwdlIPv6(const uint8_t *body, size_t length, const uint8_t *da,
    const uint8_t **out, size_t *outLength)
{
    static const uint8_t prefix[] = {0xaa,0xaa,3,0,0x17,0xf2,8,0,3,4};
    const uint8_t *ip;
    size_t at = 12, n;
    if (length < 16 + 40 || length > 2304 || memcmp(body, prefix, sizeof(prefix))) return 0;
    if (body[at] == 3) {
        unsigned first = 1;
        for (;;) {
            unsigned type, optionBytes;
            if (length - at < 2) return 0;
            type = body[at]; optionBytes = body[at + 1];
            at += 2;
            if (optionBytes > length - at) return 0;
            at += optionBytes;
            if (type == 3 && !first) break;
            first = 0;
        }
    } else {
        if (body[at] || body[at + 1]) return 0;
        at += 2;
    }
    if (length - at < 42 || body[at] != 0x86 || body[at+1] != 0xdd) return 0;
    ip = body + at + 2; n = length - at - 2;
    if ((ip[0] >> 4) != 6 || n - 40 != ((unsigned)ip[4] << 8 | ip[5])) return 0;
    if (ip[24] == 0xff) {
        static const uint8_t zero[16] = {0};
        if ((ip[25] & 15) != 2 || da[0] != 0x33 || da[1] != 0x33 ||
            memcmp(da + 2, ip + 36, 4)) return 0;
        /* DAD neighbor solicitation may originate at ::. */
        if (!MarcoAwdlIsLinkLocal(ip + 8) &&
            (memcmp(ip + 8, zero, 16) || n < 64 || ip[6] != 58 || ip[40] != 135)) return 0;
    } else if (!MarcoAwdlIsLinkLocal(ip + 8) || !MarcoAwdlIsLinkLocal(ip + 24) || (da[0] & 1))
        return 0;
    *out = ip; *outLength = n;
    return 1;
}

static inline uint32_t MarcoCrc32Ieee80211(const uint8_t *hdr, size_t hdrLen,
    const uint8_t *body, size_t bodyLen)
{
    uint32_t crc = 0xffffffffu;
    size_t i;
    unsigned bit;
    for (i = 0; i < hdrLen; ++i) {
        crc ^= hdr[i];
        for (bit = 0; bit < 8u; ++bit)
            crc = (crc >> 1) ^ (0xedb88320u & (0u - (crc & 1u)));
    }
    for (i = 0; i < bodyLen; ++i) {
        crc ^= body[i];
        for (bit = 0; bit < 8u; ++bit)
            crc = (crc >> 1) ^ (0xedb88320u & (0u - (crc & 1u)));
    }
    return ~crc;
}

static inline int MarcoRxParseMpduEnvelope(uint8_t version, const MarcoAwdlRxFilter *filter,
    const uint8_t *packet, size_t capacity, const uint8_t **outDesc, const uint8_t **outMac,
    const uint8_t **outBody, size_t *outBodyLength, unsigned *outSubtype, int allowActionForAnyPeer)
{
    static const uint8_t bssid[6] = {0,0x25,0,0xff,0x94,0x73};
    static const uint8_t zero[6] = {0};
    static const uint8_t multiPeer[6] = {0x02u,0xffu,0xffu,0xffu,0xffu,0xfeu};
    enum { DescBytes = 64 };
    const uint8_t *desc, *mac, *body;
    uint32_t word, status;
    size_t packetLength, header = 24, mpdu, pad, tail, bodyLength;
    unsigned fc, subtype;
    int isMultiPeer;
    if (version != 5 || !MarcoAwdlRxFilterValid(filter) || !packet || capacity < 8 ||
        capacity > MarcoRxBufferBytes) return 0;
    word = MarcoAx101AliveLe32(packet);
    packetLength = word & 0x3fffu;
    if ((word & 0x003f0000u) || packetLength > capacity - 4 || packetLength < 4 + DescBytes ||
        packet[4] != 0xc1 || packet[5] != 0 || !(packet[7] & 0x80)) return 0;
    desc = packet + 8;
    mpdu = MarcoAx101AliveLe16(desc);
    status = MarcoAx101AliveLe32(desc + 12);
    if (mpdu < header || mpdu > packetLength - 4 - DescBytes || desc[42] != filter->channel ||
        (status & 3u) != 3u || (status & (0x700u | (1u << 22)))) return 0;
    mac = desc + DescBytes;
    fc = MarcoAx101AliveLe16(mac);
    subtype = fc & 0xfcu;
    isMultiPeer = memcmp(filter->peer, multiPeer, 6u) == 0;
    if ((fc & 0x4703u) || (mac[22] & 15u) || memcmp(mac + 16, bssid, 6) ||
        !MarcoAwdlStationAddress(mac + 10) || !memcmp(mac + 10, filter->local, 6) ||
        !memcmp(mac + 10, multiPeer, 6u)) return 0;
    if (!isMultiPeer && memcmp(mac + 10, filter->peer, 6) &&
        (!allowActionForAnyPeer || subtype != 0xd0 || memcmp(filter->peer, zero, 6)))
        return 0;
    if (subtype == 0x88) header += 2;
    else if (subtype != 0x08 && subtype != 0xd0) return 0;
    if ((fc & 0x8000u) && subtype != 0x08) header += 4;
    pad = (desc[3] & 0x20u) ? 2 : 0;
    tail = (desc[2] & 0xf0u) >> 3; /* MIC/FCS length, measured in two-byte units */
    if (header + pad + tail >= mpdu || (tail != 0 && tail != 4)) return 0;
    body = mac + header + pad; bodyLength = mpdu - header - pad - tail;
    if (tail == 0 && bodyLength >= 20u &&
        MarcoCrc32Ieee80211(mac, header, body, bodyLength - 4u) == MarcoAx101AliveLe32(body + bodyLength - 4u)) {
        bodyLength -= 4u;
    }
    *outDesc = desc;
    *outMac = mac;
    *outBody = body;
    *outBodyLength = bodyLength;
    *outSubtype = subtype;
    return 1;
}

static inline MarcoAwdlRxKind MarcoRxReadAwdlMpdu(uint8_t version, const MarcoAwdlRxFilter *filter,
    const uint8_t *packet, size_t capacity, MarcoAwdlRxEvent *event)
{
    static const uint8_t broadcast[6] = {255,255,255,255,255,255};
    static const uint8_t actionPrefix[] = {0x7f,0,0x17,0xf2,8,0x10};
    const uint8_t *desc, *mac, *body;
    size_t bodyLength;
    unsigned subtype;
    MarcoAwdlRxKind kind;
    if (!event) return MarcoAwdlRxDrop;
    memset(event, 0, sizeof(*event));
    if (!MarcoRxParseMpduEnvelope(version, filter, packet, capacity,
            &desc, &mac, &body, &bodyLength, &subtype, 1))
        return MarcoAwdlRxDrop;
    if (subtype == 0xd0) {
        if (bodyLength < 16 || memcmp(body, actionPrefix, sizeof(actionPrefix)) ||
            (body[6] != 0 && body[6] != 3) ||
            (memcmp(mac+4, filter->local, 6) && memcmp(mac+4, broadcast, 6))) return MarcoAwdlRxDrop;
        kind = MarcoAwdlRxAction;
    } else {
        if (memcmp(mac+4, filter->local, 6) && !(mac[4] == 0x33 && mac[5] == 0x33)) return MarcoAwdlRxDrop;
        /* AX210 firmware may deaggregate an A-MSDU while retaining its QoS
         * A-MSDU bit on each delivered MSDU. Unsplit aggregates are handled
         * separately by MarcoRxReadAwdlAmsduIpv6. */
        if (subtype == 0x88 && (mac[24] & 0x80) && !(desc[3] & 0x40)) return MarcoAwdlRxDrop;
        if (!MarcoAwdlIPv6(body, bodyLength, mac+4, &body, &bodyLength)) return MarcoAwdlRxDrop;
        kind = MarcoAwdlRxIpv6;
    }
    event->kind = kind;
    event->body = body; event->length = bodyLength;
    memcpy(event->source, mac+10, 6); memcpy(event->destination, mac+4, 6);
    event->channel = desc[42];
    event->sequence = (uint16_t)(MarcoAx101AliveLe16(mac+22) >> 4);
    event->gp2Microseconds = MarcoAx101AliveLe32(desc + 44);
    return kind;
}

static inline unsigned MarcoRxReadAwdlAmsduIpv6(uint8_t version, const MarcoAwdlRxFilter *filter,
    const uint8_t *packet, size_t capacity, MarcoAwdlRxEvent outEvents[16])
{
    const uint8_t *desc, *mac, *body;
    size_t bodyLength, at = 0;
    unsigned subtype, count = 0, i;
    if (!outEvents) return 0u;
    if (!MarcoRxParseMpduEnvelope(version, filter, packet, capacity,
            &desc, &mac, &body, &bodyLength, &subtype, 0))
        return 0u;
    if (subtype != 0x88u || !(mac[24] & 0x80u) || (desc[3] & 0x40u)) return 0u;
    if (memcmp(mac + 4, filter->local, 6) && !(mac[4] == 0x33 && mac[5] == 0x33)) return 0u;
    while (at < bodyLength) {
        const uint8_t *sub, *ip = NULL;
        size_t remaining = bodyLength - at, subLen, ipLen = 0, nextAt, padBytes;
        if (count >= 16u || remaining < 14u) return 0u;
        sub = body + at;
        /* FragAttacks CVE-2020-24588 defense: require every subframe DA/SA to match outer MPDU */
        if (memcmp(sub, mac + 4, 6) != 0 || memcmp(sub + 6, mac + 10, 6) != 0) return 0u;
        subLen = ((size_t)sub[12] << 8) | sub[13];
        if (subLen < 56u || subLen > remaining - 14u) return 0u;
        if (!MarcoAwdlIPv6(sub + 14u, subLen, sub, &ip, &ipLen)) return 0u;
        memset(&outEvents[count], 0, sizeof(outEvents[count]));
        outEvents[count].kind = MarcoAwdlRxIpv6;
        outEvents[count].body = ip;
        outEvents[count].length = ipLen;
        memcpy(outEvents[count].source, mac + 10, 6);
        memcpy(outEvents[count].destination, mac + 4, 6);
        outEvents[count].channel = desc[42];
        outEvents[count].sequence = (uint16_t)(MarcoAx101AliveLe16(mac + 22) >> 4);
        outEvents[count].gp2Microseconds = MarcoAx101AliveLe32(desc + 44);
        ++count;
        nextAt = at + 14u + subLen;
        if (nextAt == bodyLength) {
            at = nextAt;
            break;
        }
        padBytes = (4u - (unsigned)((14u + subLen) & 3u)) & 3u;
        if (padBytes > bodyLength - nextAt) return 0u;
        for (i = 0; i < padBytes; ++i) {
            if (body[nextAt + i] != 0u) return 0u;
        }
        at = nextAt + padBytes;
    }
    return count;
}

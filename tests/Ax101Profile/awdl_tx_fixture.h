/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include "../../drivers/ax101/awdl_tx.h"
#include <assert.h>

static const uint8_t local[] = {0x02,0x10,0x11,0x12,0x13,0x14};
static const uint8_t peer[] = {0x02,0xa0,0xa1,0xa2,0xa3,0xa4};
static const uint8_t localIp[] = {0xfe,0x80,0,0,0,0,0,0,0,0x10,0x11,0xff,0xfe,0x12,0x13,0x14};
static const uint8_t peerIp[] = {0xfe,0x80,0,0,0,0,0,0,0,0xa0,0xa1,0xff,0xfe,0xa2,0xa3,0xa4};
static const uint8_t bssid[] = {0,0x25,0,0xff,0x94,0x73};
static const uint8_t shortMsdu[] = {0xaa,0xaa,3,0,0x17,0xf2,8,0,3,4,0x34,0x12,0,0,0x86,0xdd};
enum { MaxFrame = 26 + 2304 };

typedef struct Fixture {
    MarcoAwdlPhyPolicy policy;
    MarcoAwdlPhyState phy;
    MarcoAwdlTxQueue queue;
    MarcoAwdlTxWindow window;
} Fixture;

static Fixture fixture(void)
{
    Fixture f = {0};
    MarcoAwdlPhyCommand command;
    uint8_t ack[8] = {4,0,0,0,8,1,1,0};
    f.policy.generation = 8; f.policy.rxAntennaMask = 1; f.policy.allowed[5] = 1u << 4;
    assert(MarcoAwdlPhyBeginClass(&f.phy,&f.policy,44,115));
    assert(MarcoAwdlPhyNext(&f.phy,&f.policy,1,&command));
    assert(MarcoAwdlPhyCompleteRx(&f.phy,&f.policy,ack,sizeof(ack)) == 1);
    ack[5]=5; ack[6]=2;
    assert(MarcoAwdlPhyNext(&f.phy,&f.policy,2,&command));
    assert(MarcoAwdlPhyCompleteRx(&f.phy,&f.policy,ack,sizeof(ack)) == 1);
    f.queue.generation = 8; f.queue.allocationGeneration = 14; f.queue.reservationSerial = 19;
    f.queue.stationId = 3; f.queue.queueId = 5; f.queue.writePointer = 0x103; f.queue.ringDepth = MarcoPeerRingDepth;
    f.queue.ready = 1; f.queue.commandVersion = 10;
    memcpy(f.queue.localMac,local,6); memcpy(f.queue.peerMac,peer,6);
    f.window.generation=8; f.window.allocationGeneration=14;
    f.window.opensUs=8000; f.window.deadlineUs=31000;
    f.window.channel=44; f.window.operatingClass=115;
    return f;
}

/* The normal form is the byte format from AwdlLink.TrySendIpv6. Varying
 * the frame subtype exercises the separate nonaggregated QoS pad case. */
static size_t frame(uint8_t *bytes, int qos, size_t ipBodyBytes)
{
    size_t header = qos ? 26u : 24u;
    uint8_t *ip = bytes + header + 16;
    assert(ipBodyBytes <= 2304 - 56);
    memset(bytes,0,MaxFrame);
    bytes[0] = qos ? 0x88 : 0x08;
    memcpy(bytes + 4,peer,6); memcpy(bytes + 10,local,6); memcpy(bytes + 16,bssid,6);
    bytes[22] = 0x40; bytes[23] = 0x23;
    memcpy(bytes + header,shortMsdu,sizeof(shortMsdu));
    ip[0] = 0x60; ip[4] = (uint8_t)(ipBodyBytes >> 8); ip[5] = (uint8_t)ipBodyBytes;
    ip[6] = 59; ip[7] = 255;
    memcpy(ip + 8,localIp,16); memcpy(ip + 24,peerIp,16);
    memset(ip + 40,0xef,ipBodyBytes);
    return header + 56 + ipBodyBytes;
}

static int prepare(Fixture *f, const uint8_t *bytes, size_t length, uint64_t now, MarcoAwdlPreparedTx *out)
{
    return MarcoAwdlTxPrepare(&f->queue,&f->phy,&f->policy,&f->window,now,bytes,length,out);
}

/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include "peer_port.h"

enum { MarcoPortQuery=0x80b, MarcoPortRead=0x80c, MarcoPortWrite=0x80d, MarcoPortOpenOutbound=0x80e, MarcoPortCloseOutbound=0x80f };
typedef enum MarcoPortIo { MarcoIoOk, MarcoIoInvalid, MarcoIoStale, MarcoIoFull, MarcoIoShort } MarcoPortIo;

static inline uint64_t MarcoPortReadToken(const uint8_t *p)
{
    uint64_t n=0;
    unsigned i;
    for (i=0;i<8;++i) n|=(uint64_t)p[i]<<(8u*i);
    return n;
}
/* Caller has already checked the live file owner/epoch under its lock.
 * Input and output may be the same METHOD_BUFFERED system buffer. */
static inline MarcoPortIo MarcoPortExchange(MarcoPeerPort *p, unsigned op,
    const uint8_t *in, size_t insz, uint8_t *out, size_t outsz, uint64_t now, size_t *used)
{
    unsigned i;
    MarcoPortPacket *head;
    enum MarcoPortResult pushed;
    *used=0;
    if (op==MarcoPortQuery) {
        if (insz || outsz!=32 || !out) return MarcoIoInvalid;
        if (!p || !p->token) return MarcoIoOk;
        memset(out,0,32);
        out[0]=1; out[4]=(uint8_t)p->mode;
        for (i=0;i<8;++i) out[8+i]=(uint8_t)(p->token>>(8u*i));
        memcpy(out+16,p->local,6); memcpy(out+22,p->peer,6);
        *used=32; return MarcoIoOk;
    }
    if (!in || insz<12 || in[0]!=1 || in[1] || in[2] || in[3]) return MarcoIoInvalid;
    if (!p || !p->token || p->token!=MarcoPortReadToken(in+4)) return MarcoIoStale;
    if (op==MarcoPortOpenOutbound) {
        uint16_t local,remote;
        if (insz!=16 || !out || outsz!=8) return MarcoIoInvalid;
        local=(uint16_t)(in[12]|((unsigned)in[13]<<8));
        remote=(uint16_t)(in[14]|((unsigned)in[15]<<8));
        if (local<1024 || MarcoIsReceiverPort(local) || !remote) return MarcoIoInvalid;
        if (p->selection.id || p->selectionSerial==UINT64_MAX) return MarcoIoFull;
        p->selection.local=local; p->selection.remote=remote; p->selection.id=++p->selectionSerial;
        for (i=0;i<8;++i) out[i]=(uint8_t)(p->selection.id>>(8u*i));
        *used=8; return MarcoIoOk;
    }
    if (op==MarcoPortCloseOutbound) {
        if (insz!=20 || outsz) return MarcoIoInvalid;
        if (!p->selection.id || p->selection.id!=MarcoPortReadToken(in+12)) return MarcoIoStale;
        memset(&p->selection,0,sizeof(p->selection)); return MarcoIoOk;
    }
    if (op==MarcoPortRead) {
        if (insz!=12 || !out || !outsz || outsz>MarcoPortMtu) return MarcoIoInvalid;
        head=MarcoPortCurrentFront(p,&p->rx,now);
        if (!head) return MarcoIoOk;
        if (outsz<head->size) return MarcoIoShort;
        memcpy(out,head->ip,head->size); *used=head->size;
        MarcoPortPop(&p->rx); return MarcoIoOk;
    }
    if (op!=MarcoPortWrite || outsz || insz>12u+MarcoPortMtu) return MarcoIoInvalid;
    pushed=MarcoPortPush(p,0,in+12,insz-12,now);
    if (pushed==MarcoPortBusy) return MarcoIoFull;
    return pushed==MarcoPortOkay ? MarcoIoOk : MarcoIoInvalid;
}

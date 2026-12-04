/* SPDX-License-Identifier: GPL-3.0-only */
/* Isolated user-mode transport for cross-language acceptance tests. */
#include <stdlib.h>
#include "../../drivers/ax101/peer_port_io.h"
#include "../../drivers/ax101/peer_tcp_proof.h"

typedef struct TestDevice {
    MarcoPeerPort port;
    MarcoTcpProof tcp;
    MarcoOutboundProof outbound;
    uint32_t tickUs;
    uint8_t local[6],peer[6];
} TestDevice;

__declspec(dllexport) int marco_port_test_stage(void *ctx, unsigned mode)
{
    TestDevice *d=ctx;
    if (!d || mode>2) return 0;
    if (!mode) { memset(&d->tcp,0,sizeof(d->tcp)); memset(&d->outbound,0,sizeof(d->outbound)); MarcoPortDiscard(&d->port); return 1; }
    return MarcoPortSelectMode(&d->port,(enum MarcoPortMode)mode,d->local,d->peer);
}
__declspec(dllexport) void *marco_port_test_open(const uint8_t local[6],const uint8_t peer[6])
{
    TestDevice *device=calloc(1,sizeof(*device));
    MarcoPeerPort *p=device ? &device->port : NULL;
    if (!p || !MarcoPortSelectMode(p,MarcoPortProven,local,peer)) { free(p); return NULL; }
    memcpy(device->local,local,6); memcpy(device->peer,peer,6);
    return device;
}
__declspec(dllexport) void marco_port_test_close(void *ctx) { free(ctx); }
__declspec(dllexport) int marco_port_test_io(void *ctx,unsigned function,const uint8_t *in,
    unsigned insz,uint8_t *out,unsigned outsz,unsigned *used)
{
    TestDevice *d=ctx;
    size_t n=0;
    MarcoPortIo io;
    if (!ctx || !used) return (int)MarcoIoInvalid;
    io=MarcoPortExchange(&d->port,function,in,insz,out,outsz,(uint64_t)++d->tickUs*10,&n);
    *used=(unsigned)n;
    return (int)io;
}
__declspec(dllexport) int marco_port_test_radio(void *ctx,int fromPeer,uint8_t *datagram,unsigned capacity)
{
    TestDevice *d=ctx;
    MarcoPeerPort *p;
    MarcoPortPacket *item;
    MarcoTcpObservation segment;
    uint64_t now;
    if (!d || !datagram) return 0;
    p=&d->port;
    now=(uint64_t)++d->tickUs*10u;
    if (fromPeer) {
        if (p->mode==MarcoPortDiscovering && MarcoSelectedTcp(&p->selection,1,datagram,capacity)) {
            if (!MarcoPortAllowsSelected(&p->selection,d->local,d->peer,1,datagram,capacity) ||
                !d->outbound.reported || !MarcoOutboundCapture(&d->outbound,p->selection.id,datagram,capacity,d->tickUs,now))
                return 0;
            d->outbound.delivered=1;
        }
        if (p->mode==MarcoPortDiscovering && MarcoReadScopedTcp(d->local,d->peer,1,datagram,capacity,&segment)) {
            (void)MarcoTcpRememberSyn(&d->tcp,&segment,now);
            if (MarcoTcpRememberFinal(&d->tcp,&segment,d->tickUs,now,datagram,capacity) && MarcoTcpIsProven(&d->tcp,now))
                (void)MarcoPortSelectMode(p,MarcoPortProven,d->local,d->peer);
        }
        return MarcoPortPush(p,1,datagram,capacity,now)==MarcoPortOkay ? (int)capacity : 0;
    }
    item=MarcoPortCurrentFront(p,&p->tx,now);
    if (!item || capacity<item->size) return 0;
    memcpy(datagram,item->ip,item->size);
    if (p->mode==MarcoPortDiscovering && MarcoSelectedTcp(&p->selection,0,datagram,item->size)) {
        if (MarcoOutboundSegment(datagram,item->size,2)) {
            MarcoOutboundPostSyn(&d->outbound,p->selection.id,datagram,d->tickUs,now);
            d->outbound.reported=1; /* successful mock firmware TX completion */
        } else if (MarcoOutboundFinal(&d->outbound,p->selection.id,datagram,item->size,now)) {
            (void)MarcoPortSelectMode(p,MarcoPortProven,d->local,d->peer);
        } else {
            MarcoPortPop(&p->tx); return 0;
        }
    }
    if (p->mode==MarcoPortDiscovering && MarcoReadScopedTcp(d->local,d->peer,0,datagram,item->size,&segment) &&
        MarcoTcpSetPosted(&d->tcp,&segment,d->tickUs,now)) {
        /* Successful mock completion of this SYN-ACK; the remote ACK below
         * must still come from the independently running TCP peer. */
        (void)MarcoTcpSetReported(&d->tcp,1,now);
    }
    MarcoPortPop(&p->tx);
    return (int)item->size;
}

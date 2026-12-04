/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
/* The model keeps the shipping radio state, firmware commands and TX path.
 * Only the OS clock, common-buffer handles, spin lock and CSR access use RAM. */
#include "../../drivers/ax101/radio_boot.h"
#include "../../drivers/ax101/gen3_boot.h"
#include <assert.h>

struct _MARCO_GEN3_BOOT { ULONG RawRevision; };
typedef struct ModelBuffer { UCHAR *bytes; ULONGLONG bus; } ModelBuffer;
static struct {
    ULONGLONG tick, atLock, atPost;
    unsigned writes, locks;
    ULONG *causeAtLock;
    BOOLEAN held, revoke;
    NTSTATUS cardStatus;
} model;

static PVOID ModelGetVirtual(WDFCOMMONBUFFER b) { return ((ModelBuffer *)b)->bytes; }
static PHYSICAL_ADDRESS ModelGetLogical(WDFCOMMONBUFFER b)
{
    PHYSICAL_ADDRESS a; a.QuadPart = (LONGLONG)((ModelBuffer *)b)->bus; return a;
}
static ULONGLONG ModelPrecise(PULONGLONG stamp) { *stamp=model.tick; return model.tick; }
#define WdfCommonBufferGetAlignedVirtualAddress ModelGetVirtual
#define WdfCommonBufferGetAlignedLogicalAddress ModelGetLogical
#define KeQueryInterruptTimePrecise ModelPrecise

BOOLEAN MarcoPeerBuffersView(const MARCO_AWDL_PEER_BUFFERS *b, MarcoPeerDmaMap *m)
{
    if (!b || !b->Tfd || !b->ByteCount || !b->Commands || !b->Bodies) return FALSE;
    m->tfd=((ModelBuffer *)b->Tfd)->bus;
    m->byteCount=((ModelBuffer *)b->ByteCount)->bus;
    return (BOOLEAN)MarcoPeerSeparateRings(m);
}

BOOLEAN MarcoDiscoveryTryBeginPublish(MARCO_DISCOVERY_LEASE *lease,ULONGLONG gen,ULONGLONG until,KIRQL *old)
{
    assert(!model.held);
    ++model.locks;
    if (model.causeAtLock) *model.causeAtLock |= MARCO_FLOW_RX;
    if (model.revoke) MarcoLeaseClose(&lease->State,lease->State.owner);
    if (model.atLock) model.tick=model.atLock;
    if (!MarcoLeaseCanPublish(&lease->State,gen,model.tick,until)) return FALSE;
    *old=PASSIVE_LEVEL; model.held=TRUE;
    return TRUE;
}
void MarcoDiscoveryEndPublish(MARCO_DISCOVERY_LEASE *lease,KIRQL old)
{
    (void)lease; assert(model.held && old==PASSIVE_LEVEL); model.held=FALSE;
}

/* Production discovery_publish.h does its own DMA fence, RF-kill, RX pending,
 * generation and final-time checks. MatchedCard is the earlier identity check. */
enum { GpControl=0x24, HwRevision=0x28, MsixHwCause=0x2808 };
static NTSTATUS MatchedCard(PUCHAR bar,SIZE_T bytes)
{
    assert(bar && bytes >= MarcoIrqBarBytes); return model.cardStatus;
}
static ULONG GetCsr(PUCHAR bar,ULONG off)
{
    ULONG x; assert(off+sizeof(x)<=MarcoIrqBarBytes);
    memcpy(&x,bar+off,sizeof(x)); return x;
}
static void SetCsr(PUCHAR bar,ULONG off,ULONG value)
{
    assert(model.held && off==0x460 && MarcoTxDataQueue(value>>16));
    memcpy(bar+off,&value,sizeof(value)); ++model.writes;
}
static BOOLEAN Unavailable(ULONG v) { return v==MAXULONG; }
static ULONGLONG Now100ns(void) { return model.atPost ? model.atPost : model.tick; }
#include "../../drivers/ax101/discovery_publish.h"
/* Socket/adapter and worker clock are not available in the user-mode fixture. */
static struct {
    uint8_t peer[6],local[6],out[MarcoPortMtu],lastRx[MarcoPortMtu];
    size_t bytes,lastBytes;
    uint64_t window,ticket;
    unsigned bootstrapCount,bindCount,rx,consumed;
    int full;
    MarcoPortSelection selected;
    int dropGroupWindow;
    ULONG gp2;
} modelPort;

ULONGLONG MarcoPortOwnerEpoch(MARCO_DISCOVERY_LEASE *lease, ULONGLONG gen)
{
    return MarcoLeaseUntil(&lease->State,gen,model.tick) ? lease->PortEpoch : 0;
}
BOOLEAN MarcoPortBootstrap(MARCO_DISCOVERY_LEASE *lease,ULONGLONG gen,ULONGLONG epoch,
    const UCHAR local[6],const UCHAR peer[6])
{
    if (!epoch || epoch!=MarcoPortOwnerEpoch(lease,gen)) return FALSE;
    memcpy(modelPort.peer,peer,6); memcpy(modelPort.local,local,6);
    ++modelPort.bootstrapCount;
    return TRUE;
}
BOOLEAN MarcoPortBind(MARCO_DISCOVERY_LEASE *lease,ULONGLONG gen,ULONGLONG epoch,
    const UCHAR local[6],const UCHAR peer[6])
{
    if (!epoch || epoch!=MarcoPortOwnerEpoch(lease,gen) || !modelPort.bootstrapCount ||
        memcmp(modelPort.peer,peer,6) || memcmp(modelPort.local,local,6)) return FALSE;
    ++modelPort.bindCount; modelPort.full=1;
    return TRUE;
}
void MarcoPortUnbind(MARCO_DISCOVERY_LEASE *lease)
{
    (void)lease; memset(modelPort.peer,0,6); modelPort.bytes=0; modelPort.full=0;
}
MarcoPortSelection MarcoPortSelected(MARCO_DISCOVERY_LEASE *lease,ULONGLONG gen,const UCHAR peer[6])
{
    MarcoPortSelection empty={0};
    return MarcoPortOwnerEpoch(lease,gen) && !memcmp(peer,modelPort.peer,6) ? modelPort.selected : empty;
}
BOOLEAN MarcoPortDeliverSelected(MARCO_DISCOVERY_LEASE *lease,ULONGLONG gen,const UCHAR peer[6],
    ULONGLONG id,const UCHAR *ip,SIZE_T n)
{
    if (!id || MarcoPortSelected(lease,gen,peer).id!=id || n>sizeof(modelPort.lastRx)) return FALSE;
    memcpy(modelPort.lastRx,ip,n); modelPort.lastBytes=n; ++modelPort.rx; return TRUE;
}
BOOLEAN MarcoPortProveSelected(MARCO_DISCOVERY_LEASE *lease,ULONGLONG gen,const UCHAR peer[6],ULONGLONG id)
{
    if (!id || MarcoPortSelected(lease,gen,peer).id!=id) return FALSE;
    ++modelPort.bindCount; modelPort.full=1; return TRUE;
}
BOOLEAN MarcoPortReceive(MARCO_DISCOVERY_LEASE *lease,ULONGLONG gen,const UCHAR peer[6],
    const UCHAR *ip,SIZE_T n)
{
    if (!MarcoPortOwnerEpoch(lease,gen) || memcmp(peer,modelPort.peer,6) ||
        !MarcoPortAllows(modelPort.local,peer,1,ip,n) || (!modelPort.full && !MarcoBootstrapShape(1,ip,n))) return FALSE;
    memcpy(modelPort.lastRx,ip,n); modelPort.lastBytes=n; ++modelPort.rx; return TRUE;
}
SIZE_T MarcoPortPeek(MARCO_DISCOVERY_LEASE *lease,ULONGLONG gen,const UCHAR peer[6],
    UCHAR *ip,SIZE_T capacity,ULONGLONG *ticket)
{
    if (!MarcoPortOwnerEpoch(lease,gen) || memcmp(peer,modelPort.peer,6) ||
        !modelPort.bytes || modelPort.bytes>capacity) return 0;
    memcpy(ip,modelPort.out,modelPort.bytes); *ticket=modelPort.ticket; return modelPort.bytes;
}
BOOLEAN MarcoPortTryBeginPublish(MARCO_DISCOVERY_LEASE *lease,ULONGLONG gen,const UCHAR peer[6],
    ULONGLONG ticket,ULONGLONG deadline,KIRQL *old)
{
    return ticket && ticket==modelPort.ticket && !memcmp(peer,modelPort.peer,6) &&
        MarcoDiscoveryTryBeginPublish(lease,gen,deadline,old);
}
void MarcoPortConsume(MARCO_DISCOVERY_LEASE *lease,ULONGLONG ticket)
{
    (void)lease; assert(!model.held && ticket==modelPort.ticket);
    modelPort.bytes=0; ++modelPort.consumed;
}
ULONGLONG MarcoPeerWindowUntil(const MARCO_RADIO_BOOT *r,ULONGLONG now,BOOLEAN group)
{
    return r->HeardPeer.generation==r->Runtime.Generation && modelPort.window>now &&
        !(group && modelPort.dropGroupWindow) ? modelPort.window : 0;
}

NTSTATUS MarcoGen3SampleClock(PUCHAR bar,SIZE_T length,ULONG *gp2,ULONGLONG *stamp)
{
    (void)bar; (void)length; assert(!model.held);
    *gp2=modelPort.gp2; *stamp=model.tick;
    return STATUS_SUCCESS;
}

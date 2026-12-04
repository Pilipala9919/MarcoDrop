/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
/* Device/owner helpers. The file callbacks hold the discovery lock while
 * checking/replacing a file lease and while exchanging its datagrams. */
static MarcoRenewResult RenewPortFileLocked(MARCO_DISCOVERY_LEASE *lease,
    uintptr_t file, ULONGLONG fileEpoch, ULONGLONG now)
{
    BOOLEAN newOwner=lease->State.owner!=file || !MarcoLeaseUntil(&lease->State,lease->State.generation,now);
    MarcoRenewResult result=Cancelling(lease) ? MarcoRenewStale :
        newOwner && lease->PortEpoch==MAXULONGLONG ? MarcoRenewOverflow :
        MarcoLeaseRenew(&lease->State,file,fileEpoch,now);
    if (result==MarcoRenewOk && newOwner) {
        MarcoPortDiscard(lease->Port);
        ++lease->PortEpoch;
    }
    return result;
}

static void ClosePortFileLocked(MARCO_DISCOVERY_LEASE *lease, uintptr_t file)
{
    if (lease->State.owner==file) MarcoPortDiscard(lease->Port);
    MarcoLeaseClose(&lease->State,file);
}

static BOOLEAN MayUsePortFileLocked(MARCO_DISCOVERY_LEASE *lease, uintptr_t file, ULONGLONG fileEpoch, ULONGLONG now)
{
    return !Cancelling(lease) && fileEpoch==lease->State.fileEpoch &&
        lease->State.owner==file && MarcoLeaseUntil(&lease->State,lease->State.generation,now)!=0;
}

static BOOLEAN ActivePortOwner(MARCO_DISCOVERY_LEASE *lease, ULONGLONG generation, ULONGLONG now)
{
    return !Cancelling(lease) && lease->Port && MarcoLeaseUntil(&lease->State,generation,now)!=0;
}

static BOOLEAN PortPeerMatches(MARCO_DISCOVERY_LEASE *lease, ULONGLONG generation, const UCHAR peer[6], ULONGLONG now)
{
    return ActivePortOwner(lease,generation,now) && lease->Port->token && !memcmp(lease->Port->peer,peer,6);
}

ULONGLONG MarcoPortOwnerEpoch(MARCO_DISCOVERY_LEASE *lease, ULONGLONG generation)
{
    KIRQL old;
    ULONGLONG epoch;
    KeAcquireSpinLock(&lease->Lock,&old);
    epoch=ActivePortOwner(lease,generation,KeQueryInterruptTime()) ? lease->PortEpoch : 0;
    KeReleaseSpinLock(&lease->Lock,old);
    return epoch;
}

static BOOLEAN OpenPeerPort(enum MarcoPortMode mode,MARCO_DISCOVERY_LEASE *lease, ULONGLONG generation, ULONGLONG epoch,
    const UCHAR local[6], const UCHAR peer[6])
{
    KIRQL old;
    BOOLEAN ok;
    KeAcquireSpinLock(&lease->Lock,&old);
    ok=ActivePortOwner(lease,generation,KeQueryInterruptTime()) && epoch==lease->PortEpoch &&
        MarcoPortSelectMode(lease->Port,mode,local,peer);
    KeReleaseSpinLock(&lease->Lock,old);
    return ok;
}

BOOLEAN MarcoPortBind(MARCO_DISCOVERY_LEASE *lease, ULONGLONG generation, ULONGLONG epoch,
    const UCHAR local[6], const UCHAR peer[6])
{
    return OpenPeerPort(MarcoPortProven,lease,generation,epoch,local,peer);
}

BOOLEAN MarcoPortBootstrap(MARCO_DISCOVERY_LEASE *lease, ULONGLONG generation, ULONGLONG epoch,
    const UCHAR local[6], const UCHAR peer[6])
{
    return OpenPeerPort(MarcoPortDiscovering,lease,generation,epoch,local,peer);
}

void MarcoPortUnbind(MARCO_DISCOVERY_LEASE *lease)
{
    KIRQL old;
    KeAcquireSpinLock(&lease->Lock,&old);
    MarcoPortDiscard(lease->Port);
    KeReleaseSpinLock(&lease->Lock,old);
}

MarcoPortSelection MarcoPortSelected(MARCO_DISCOVERY_LEASE *lease,ULONGLONG generation,const UCHAR peer[6])
{
    KIRQL old;
    MarcoPortSelection selection={0};
    KeAcquireSpinLock(&lease->Lock,&old);
    if (PortPeerMatches(lease,generation,peer,KeQueryInterruptTime())) selection=lease->Port->selection;
    KeReleaseSpinLock(&lease->Lock,old);
    return selection;
}
static BOOLEAN SelectedPortLocked(MARCO_DISCOVERY_LEASE *lease,ULONGLONG generation,const UCHAR peer[6],ULONGLONG selection,ULONGLONG now)
{
    return selection && PortPeerMatches(lease,generation,peer,now) && lease->Port->selection.id==selection;
}
BOOLEAN MarcoPortDeliverSelected(MARCO_DISCOVERY_LEASE *lease,ULONGLONG generation,const UCHAR peer[6],
    ULONGLONG selection,const UCHAR *ip,SIZE_T bytes)
{
    KIRQL old; ULONGLONG now; BOOLEAN ok;
    KeAcquireSpinLock(&lease->Lock,&old); now=KeQueryInterruptTime();
    ok=SelectedPortLocked(lease,generation,peer,selection,now) &&
        MarcoPortPush(lease->Port,1,ip,bytes,now)==MarcoPortOkay;
    KeReleaseSpinLock(&lease->Lock,old); return ok;
}
BOOLEAN MarcoPortProveSelected(MARCO_DISCOVERY_LEASE *lease,ULONGLONG generation,const UCHAR peer[6],ULONGLONG selection)
{
    KIRQL old; BOOLEAN ok;
    KeAcquireSpinLock(&lease->Lock,&old);
    ok=SelectedPortLocked(lease,generation,peer,selection,KeQueryInterruptTime());
    if (ok) lease->Port->mode=MarcoPortProven;
    KeReleaseSpinLock(&lease->Lock,old); return ok;
}

BOOLEAN MarcoPortReceive(MARCO_DISCOVERY_LEASE *lease, ULONGLONG generation,
    const UCHAR peer[6], const UCHAR *ip, SIZE_T bytes)
{
    KIRQL old;
    ULONGLONG now;
    BOOLEAN ok;
    KeAcquireSpinLock(&lease->Lock,&old);
    now=KeQueryInterruptTime();
    ok=PortPeerMatches(lease,generation,peer,now) && MarcoPortPush(lease->Port,1,ip,bytes,now)==MarcoPortOkay;
    KeReleaseSpinLock(&lease->Lock,old);
    return ok;
}

SIZE_T MarcoPortPeek(MARCO_DISCOVERY_LEASE *lease, ULONGLONG generation, const UCHAR peer[6],
    UCHAR *ip, SIZE_T capacity, ULONGLONG *ticket)
{
    KIRQL old;
    ULONGLONG now;
    SIZE_T bytes=0;
    *ticket=0;
    KeAcquireSpinLock(&lease->Lock,&old);
    now=KeQueryInterruptTime();
    if (PortPeerMatches(lease,generation,peer,now)) {
        MarcoPortPacket *head=MarcoPortCurrentFront(lease->Port,&lease->Port->tx,now);
        if (head && head->size<=capacity) {
            bytes=head->size;
            memcpy(ip,head->ip,bytes);
            *ticket=head->ticket;
        }
    }
    KeReleaseSpinLock(&lease->Lock,old);
    return bytes;
}

BOOLEAN MarcoPortTryBeginPublish(MARCO_DISCOVERY_LEASE *lease, ULONGLONG generation, const UCHAR peer[6],
    ULONGLONG ticket, ULONGLONG validThrough100ns, KIRQL *old)
{
    ULONGLONG now;
    KeAcquireSpinLock(&lease->Lock,old);
    now=KeQueryInterruptTime();
    if (PortPeerMatches(lease,generation,peer,now) && MarcoLeaseCanPublish(&lease->State,generation,now,validThrough100ns)) {
        MarcoPortPacket *head=MarcoPortCurrentFront(lease->Port,&lease->Port->tx,now);
        if (head && head->ticket==ticket) return TRUE;
    }
    KeReleaseSpinLock(&lease->Lock,*old);
    return FALSE;
}

void MarcoPortConsume(MARCO_DISCOVERY_LEASE *lease, ULONGLONG ticket)
{
    KIRQL old;
    KeAcquireSpinLock(&lease->Lock,&old);
    if (lease->Port && lease->Port->tx.count && lease->Port->tx.cells[lease->Port->tx.first].ticket==ticket)
        MarcoPortPop(&lease->Port->tx);
    KeReleaseSpinLock(&lease->Lock,old);
}

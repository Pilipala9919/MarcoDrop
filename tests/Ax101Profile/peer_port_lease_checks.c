// SPDX-License-Identifier: GPL-3.0-only
#include "../../drivers/ax101/discovery_control.h"
#include "../../drivers/ax101/peer_port_io.h"
#include <assert.h>
#include <stdio.h>

static MARCO_DISCOVERY_LEASE radioLease;
static MarcoPeerPort port;
static volatile LONG cancel;
static int held;
static ULONGLONG clock100ns;
static const UCHAR localMac[6]={2,1,2,3,4,5}, peerMac[6]={2,5,4,3,2,1};
enum { First=21, Second=22 };

static void Acquire(KSPIN_LOCK *lock, KIRQL *old)
{
    assert(lock==&radioLease.Lock && old && !held); *old=PASSIVE_LEVEL; held=1;
}
static void Release(KSPIN_LOCK *lock, KIRQL old)
{
    assert(lock==&radioLease.Lock && held && old==PASSIVE_LEVEL); held=0;
}
static ULONGLONG Now(void) { assert(held); return clock100ns; }
static BOOLEAN Cancelling(MARCO_DISCOVERY_LEASE *s)
{
    assert(s==&radioLease && held);
    return !s->RadioCancel || *s->RadioCancel!=0;
}
#undef KeAcquireSpinLock
#undef KeReleaseSpinLock
#undef KeQueryInterruptTime
#define KeAcquireSpinLock Acquire
#define KeReleaseSpinLock Release
#define KeQueryInterruptTime Now
#include "../../drivers/ax101/peer_port_owner.h"

static MarcoRenewResult Renew(uintptr_t file, ULONGLONG epoch)
{
    KIRQL old;
    MarcoRenewResult result;
    Acquire(&radioLease.Lock,&old);
    result=RenewPortFileLocked(&radioLease,file,epoch,Now());
    Release(&radioLease.Lock,old);
    return result;
}

static void CloseFile(uintptr_t file)
{
    KIRQL old;
    Acquire(&radioLease.Lock,&old);
    ClosePortFileLocked(&radioLease,file);
    Release(&radioLease.Lock,old);
}

static MarcoPortIo FileIo(uintptr_t file, ULONGLONG epoch, unsigned operation, const UCHAR *input, SIZE_T size,
    UCHAR *output, SIZE_T capacity, SIZE_T *used)
{
    KIRQL old;
    MarcoPortIo result;
    Acquire(&radioLease.Lock,&old);
    *used=0;
    result=MayUsePortFileLocked(&radioLease,file,epoch,Now()) ?
        MarcoPortExchange(radioLease.Port,operation,input,size,output,capacity,Now(),used) : MarcoIoStale;
    Release(&radioLease.Lock,old);
    return result;
}

static void Packet(UCHAR ip[60], int incoming)
{
    memset(ip,0,60); ip[0]=0x60; ip[5]=20; ip[6]=6; ip[7]=64;
    MarcoPortAddress(incoming ? peerMac : localMac,ip+8); MarcoPortAddress(incoming ? localMac : peerMac,ip+24);
    ip[incoming ? 42 : 40]=0x22; ip[incoming ? 43 : 41]=0x45;
    ip[incoming ? 40 : 42]=0xb3; ip[incoming ? 41 : 43]=0x0;
    ip[52]=0x50; ip[53]=incoming ? 0xc2 : 0x52;
}

static void TokenHeader(UCHAR *hdr, ULONGLONG token)
{
    unsigned i;
    memset(hdr,0,12); hdr[0]=1;
    for (i=0;i<8;++i) hdr[4+i]=(UCHAR)(token>>(i*8));
}

int main(void)
{
    ULONGLONG fepoch, epoch, token, firstTicket, secondTicket, got, until;
    UCHAR ip[60], packet[72], copy[64], desc[32];
    KIRQL old;
    SIZE_T used;
    radioLease.Port=&port; radioLease.RadioCancel=&cancel; clock100ns=500;
    MarcoLeaseStart(&radioLease.State,11);
    fepoch=radioLease.State.fileEpoch;
    assert(!MarcoPortOwnerEpoch(&radioLease,11) && Renew(First,fepoch)==MarcoRenewOk);
    epoch=MarcoPortOwnerEpoch(&radioLease,11);
    assert(epoch && !MarcoPortBootstrap(&radioLease,12,epoch,localMac,peerMac));
    assert(MarcoPortBootstrap(&radioLease,11,epoch,localMac,peerMac));
    token=port.token;
    assert(FileIo(First,fepoch,MarcoPortQuery,NULL,0,desc,32,&used)==MarcoIoOk && used==32 && desc[4]==2);
    assert(Renew(Second,fepoch)==MarcoRenewBusy && radioLease.PortEpoch==epoch && port.token==token);
    assert(FileIo(Second,fepoch,MarcoPortQuery,NULL,0,desc,32,&used)==MarcoIoStale && !used);
    CloseFile(Second);
    assert(port.token==token && Renew(First,fepoch)==MarcoRenewOk && radioLease.PortEpoch==epoch);
    Packet(ip,1);
    assert(!MarcoPortReceive(&radioLease,11,localMac,ip,60) && MarcoPortReceive(&radioLease,11,peerMac,ip,60));
    TokenHeader(packet,token);
    assert(FileIo(First,fepoch,MarcoPortRead,packet,12,copy,sizeof(copy),&used)==MarcoIoOk && used==60 && !memcmp(copy,ip,60));
    assert(MarcoPortBind(&radioLease,11,epoch,localMac,peerMac) && port.token==token && port.mode==MarcoPortProven);
    Packet(packet+12,0);
    assert(FileIo(First,fepoch,MarcoPortWrite,packet,72,NULL,0,&used)==MarcoIoOk);
    assert(MarcoPortPeek(&radioLease,11,peerMac,copy,59,&got)==0 && !got);
    assert(MarcoPortPeek(&radioLease,11,peerMac,copy,64,&firstTicket)==60 && firstTicket && !memcmp(copy,packet+12,60));
    assert(!MarcoPortTryBeginPublish(&radioLease,11,peerMac,firstTicket,clock100ns,&old) && !held);
    assert(MarcoPortTryBeginPublish(&radioLease,11,peerMac,firstTicket,clock100ns+10,&old) && held);
    Release(&radioLease.Lock,old); /* A failed/late hardware post leaves this ticket retryable. */
    assert(MarcoPortPeek(&radioLease,11,peerMac,copy,64,&got)==60 && got==firstTicket);
    assert(MarcoPortTryBeginPublish(&radioLease,11,peerMac,firstTicket,clock100ns+10,&old) && held);
    Release(&radioLease.Lock,old);
    MarcoPortConsume(&radioLease,firstTicket);
    assert(!MarcoPortTryBeginPublish(&radioLease,11,peerMac,firstTicket,clock100ns+10,&old) && !held);

    /* Queue lifetime is shorter than lease lifetime. A missed timer still
     * cannot post stale data even though the same radio owner remains valid. */
    assert(FileIo(First,fepoch,MarcoPortWrite,packet,72,NULL,0,&used)==MarcoIoOk);
    assert(MarcoPortPeek(&radioLease,11,peerMac,copy,64,&firstTicket)==60);
    clock100ns+=10000000;
    assert(MarcoPortOwnerEpoch(&radioLease,11)==epoch);
    assert(!MarcoPortTryBeginPublish(&radioLease,11,peerMac,firstTicket,clock100ns+10,&old) && !held);
    assert(!MarcoPortPeek(&radioLease,11,peerMac,copy,64,&got) && !got);

    /* No service tick in between: the same file renews after expiration.
     * Both its token and the radio's previously captured owner epoch expire. */
    assert(FileIo(First,fepoch,MarcoPortWrite,packet,72,NULL,0,&used)==MarcoIoOk);
    assert(MarcoPortPeek(&radioLease,11,peerMac,copy,64,&firstTicket)==60);
    until=radioLease.State.until;
    clock100ns=until;
    assert(!MarcoPortOwnerEpoch(&radioLease,11) && !MarcoPortReceive(&radioLease,11,peerMac,ip,60));
    assert(!MarcoPortTryBeginPublish(&radioLease,11,peerMac,firstTicket,clock100ns+1,&old));
    assert(Renew(First,fepoch)==MarcoRenewOk && radioLease.PortEpoch!=epoch && !port.token);
    assert(!MarcoPortBind(&radioLease,11,epoch,localMac,peerMac));
    assert(MarcoPortBind(&radioLease,11,radioLease.PortEpoch,localMac,peerMac) && port.token!=token);
    assert(FileIo(First,fepoch,MarcoPortWrite,packet,72,NULL,0,&used)==MarcoIoStale);
    TokenHeader(packet,port.token);
    assert(FileIo(First,fepoch,MarcoPortWrite,packet,72,NULL,0,&used)==MarcoIoOk);
    assert(MarcoPortPeek(&radioLease,11,peerMac,copy,64,&secondTicket)==60 && secondTicket!=firstTicket);
    MarcoPortConsume(&radioLease,firstTicket);
    assert(MarcoPortPeek(&radioLease,11,peerMac,copy,64,&got)==60 && got==secondTicket);

    /* A posted completion/old file cleanup cannot retire another owner's
     * identically addressed packet. Cancellation may precede D0 teardown. */
    CloseFile(First);
    assert(Renew(Second,fepoch)==MarcoRenewOk);
    assert(MarcoPortBootstrap(&radioLease,11,radioLease.PortEpoch,localMac,peerMac));
    CloseFile(First);
    TokenHeader(packet,port.token);
    assert(FileIo(First,fepoch,MarcoPortWrite,packet,72,NULL,0,&used)==MarcoIoStale);
    assert(FileIo(Second,fepoch,MarcoPortWrite,packet,72,NULL,0,&used)==MarcoIoOk);
    MarcoPortConsume(&radioLease,secondTicket);
    assert(MarcoPortPeek(&radioLease,11,peerMac,copy,64,&got)==60 && got!=secondTicket);
    assert(!MarcoPortTryBeginPublish(&radioLease,11,peerMac,secondTicket,clock100ns+1,&old));
    cancel=1;
    assert(!MarcoPortTryBeginPublish(&radioLease,11,peerMac,got,clock100ns+10,&old) && !held);
    assert(!MarcoPortBind(&radioLease,11,radioLease.PortEpoch,localMac,peerMac) && Renew(Second,fepoch)==MarcoRenewStale);
    assert(FileIo(Second,fepoch,MarcoPortQuery,NULL,0,desc,32,&used)==MarcoIoStale);
    MarcoPortUnbind(&radioLease); MarcoLeaseStop(&radioLease.State);
    cancel=0; MarcoLeaseStart(&radioLease.State,12);
    assert(Renew(Second,fepoch)==MarcoRenewStale);
    assert(Renew(First,radioLease.State.fileEpoch)==MarcoRenewOk);
    assert(!MarcoPortOwnerEpoch(&radioLease,11) && !MarcoPortBind(&radioLease,11,radioLease.PortEpoch,localMac,peerMac));
    assert(MarcoPortBootstrap(&radioLease,12,radioLease.PortEpoch,localMac,peerMac));
    clock100ns=0;
    CloseFile(First); radioLease.PortEpoch=MAXULONGLONG;
    assert(Renew(Second,radioLease.State.fileEpoch)==MarcoRenewOverflow && !port.token && !held);
    puts("AX101 kernel port lease and publication checks passed: owner continuity, retry tickets, expiry, cleanup, cancel and resume.");
    return 0;
}

/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include <ntddk.h>
#include <wdf.h>
#include "discovery_lease.h"
#include "peer_port.h"

typedef struct _MARCO_DISCOVERY_LEASE {
    KSPIN_LOCK Lock;
    volatile LONG *RadioCancel;
    MarcoDiscoveryState State;
    MarcoPeerPort *Port;
    ULONGLONG PortEpoch;
} MARCO_DISCOVERY_LEASE;

void MarcoInitDiscoveryControl(PWDFDEVICE_INIT init);
NTSTATUS MarcoCreateDiscoveryControl(WDFDEVICE device, MARCO_DISCOVERY_LEASE *lease, volatile LONG *radioCancel);
void MarcoDiscoveryOpenGeneration(MARCO_DISCOVERY_LEASE *lease, ULONGLONG generation);
void MarcoDiscoveryEndGeneration(MARCO_DISCOVERY_LEASE *lease);
ULONGLONG MarcoDiscoveryLeaseUntil(MARCO_DISCOVERY_LEASE *lease, ULONGLONG generation);
/* On success hold this guard across only the nonblocking, final CSR publication. */
BOOLEAN MarcoDiscoveryTryBeginPublish(MARCO_DISCOVERY_LEASE *lease, ULONGLONG generation,
    ULONGLONG validThrough100ns, KIRQL *oldIrql);
void MarcoDiscoveryEndPublish(MARCO_DISCOVERY_LEASE *lease, KIRQL oldIrql);

ULONGLONG MarcoPortOwnerEpoch(MARCO_DISCOVERY_LEASE *lease, ULONGLONG generation);
BOOLEAN MarcoPortBind(MARCO_DISCOVERY_LEASE *lease, ULONGLONG generation, ULONGLONG epoch,
    const UCHAR local[6], const UCHAR peer[6]);
BOOLEAN MarcoPortBootstrap(MARCO_DISCOVERY_LEASE *lease, ULONGLONG generation, ULONGLONG epoch,
    const UCHAR local[6], const UCHAR peer[6]);
void MarcoPortUnbind(MARCO_DISCOVERY_LEASE *lease);
MarcoPortSelection MarcoPortSelected(MARCO_DISCOVERY_LEASE *lease,ULONGLONG generation,const UCHAR peer[6]);
BOOLEAN MarcoPortDeliverSelected(MARCO_DISCOVERY_LEASE *lease,ULONGLONG generation,const UCHAR peer[6],
    ULONGLONG selection,const UCHAR *ip,SIZE_T bytes);
BOOLEAN MarcoPortProveSelected(MARCO_DISCOVERY_LEASE *lease,ULONGLONG generation,const UCHAR peer[6],
    ULONGLONG selection);
BOOLEAN MarcoPortReceive(MARCO_DISCOVERY_LEASE *lease, ULONGLONG generation,
    const UCHAR peer[6], const UCHAR *ip, SIZE_T bytes);
SIZE_T MarcoPortPeek(MARCO_DISCOVERY_LEASE *lease, ULONGLONG generation, const UCHAR peer[6],
    UCHAR *ip, SIZE_T capacity, ULONGLONG *ticket);
BOOLEAN MarcoPortTryBeginPublish(MARCO_DISCOVERY_LEASE *lease, ULONGLONG generation, const UCHAR peer[6],
    ULONGLONG ticket, ULONGLONG validThrough100ns, KIRQL *old);
void MarcoPortConsume(MARCO_DISCOVERY_LEASE *lease, ULONGLONG ticket);

/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include <ntddk.h>
#include <wdf.h>
#include "awdl_peer.h"

/* One private set per device/boot. Serialized with radio start and stop. */
typedef struct _MARCO_AWDL_PEER_BUFFERS {
    WDFCOMMONBUFFER Tfd, ByteCount, Commands, Bodies;
} MARCO_AWDL_PEER_BUFFERS;

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS MarcoPeerBuffersCreate(WDFDMAENABLER enabler, MARCO_AWDL_PEER_BUFFERS *buffers);
BOOLEAN MarcoPeerBuffersView(const MARCO_AWDL_PEER_BUFFERS *buffers, MarcoPeerDmaMap *map);
/* Stop has fenced all device access, or these addresses were never published. */
_IRQL_requires_(PASSIVE_LEVEL)
void MarcoPeerBuffersDestroy(MARCO_AWDL_PEER_BUFFERS *buffers);

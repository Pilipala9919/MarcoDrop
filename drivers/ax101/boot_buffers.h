/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include <ntddk.h>
#include <wdf.h>
#include "firmware_layout.h"
#include "gen3_scratch.h"

/* Opaque to the rest of the driver. There is no user-mode entry point. */
typedef struct _MARCO_AX101_BOOT_BUFFERS MARCO_AX101_BOOT_BUFFERS;

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS MarcoBootCreateEnabler(WDFDEVICE device, WDFDMAENABLER *enabler);

/* Only firmware.c supplies this immutable image, after validating the full
 * pinned SHA-256 and parsing its layout for this exact hardware profile.
 * The caller serializes staging and teardown with the active D0 generation.
 * Initialize *result to NULL; a populated result must be released first. */
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS MarcoBootStageFirmware(WDFDMAENABLER enabler, MarcoAx101Profile profile,
    const UCHAR *verifiedImage, size_t length, const MarcoAx101FirmwareLayout *layout,
    MARCO_AX101_BOOT_BUFFERS **result);

/* Borrowed while the caller holds this D0 generation; no user-mode interface. */
BOOLEAN MarcoBootGetInputs(const MARCO_AX101_BOOT_BUFFERS *buffers,
    const MarcoAx101DramMap **dram, WDFCOMMONBUFFER *iml);

_IRQL_requires_(PASSIVE_LEVEL)
void MarcoBootReleaseBuffers(MARCO_AX101_BOOT_BUFFERS *buffers);

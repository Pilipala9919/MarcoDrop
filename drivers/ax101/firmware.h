/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include <ntddk.h>
#include <wdf.h>
#include "profile.h"
#include "identity.h"
#include "radio_boot.h"

typedef struct _MARCO_FIRMWARE_STATE {
    KMUTEX Mutex;
    WDFWORKITEM WorkItem;
    WDFTIMER RuntimeTimer;
    ULONGLONG PublishedAt;
    MARCO_RUNTIME_OBSERVATION PublishedRuntime;
    WDFDMAENABLER DmaEnabler;
    NTSTATUS DmaEnablerStatus;
    ULONGLONG Generation;
    BOOLEAN Active;
    BOOLEAN WorkerScheduled;
    MarcoAx101Profile Profile;
    MARCO_AX101_OBSERVATION_V3 Sample;
    MARCO_RADIO_BOOT Radio;
    struct _MARCO_AX101_BOOT_BUFFERS* BootBuffers;
} MARCO_FIRMWARE_STATE;

NTSTATUS MarcoFirmwareInit(WDFDEVICE Device, MARCO_FIRMWARE_STATE* State);
NTSTATUS MarcoQueueFirmware(WDFDEVICE Device, MARCO_FIRMWARE_STATE* State,
    MarcoAx101Profile Profile, const MARCO_AX101_OBSERVATION_V2* Sample);
NTSTATUS MarcoForgetFirmware(WDFDEVICE Device, MARCO_FIRMWARE_STATE* State, const char* Reason);

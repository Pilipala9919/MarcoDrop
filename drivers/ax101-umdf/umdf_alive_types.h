/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include <winioctl.h>
#include "umdf_alive_boot.h"

#define IOCTL_MARCODROP_AX101_BOOT_ALIVE \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x810, METHOD_BUFFERED, FILE_WRITE_DATA)

static const GUID MarcoAx101UmdfBootInterfaceGuid = {
    0x7c8a6641, 0x6b44, 0x4a37, { 0x9a, 0x4e, 0x52, 0xf8, 0xc9, 0x4f, 0x10, 0x10 }
};

/* DEVPKEY_Device_DmaRemappingPolicy: {83DA6326-97A6-4088-9453-A1923F573B29} 18 */
static const DEVPROPKEY MarcoDmaRemappingPolicyKey = {
    { 0x83da6326, 0x97a6, 0x4088, { 0x94, 0x53, 0xa1, 0x92, 0x3f, 0x57, 0x3b, 0x29 } }, 18
};

typedef struct _MARCO_UMDF_ALIVE_IRQ_STATE {
    WDFDEVICE Device;
    PUCHAR Bar;
    WDFINTERRUPT Vectors[MarcoIrqVectorCount];
    ULONG Count;
    HANDLE WakeEvent;
    volatile LONG Pending;
    volatile LONG Active;
} MARCO_UMDF_ALIVE_IRQ_STATE;

typedef struct {
    MARCO_UMDF_ALIVE_IRQ_STATE Irq;
    MarcoUmdfAweStage Stage;
    READINESS_SAMPLE InitialReadiness;
    volatile LONG BootAttempted;
    BOOLEAN D0Active;
} MARCO_UMDF_ALIVE_RUNTIME;

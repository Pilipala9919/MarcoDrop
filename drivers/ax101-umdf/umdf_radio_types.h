/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include "umdf_alive_types.h"
#include "umdf_radio_runtime.h"

#define IOCTL_MARCODROP_AX101_START_RADIO \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x812, METHOD_BUFFERED, FILE_WRITE_DATA)
#define IOCTL_MARCODROP_AX101_QUERY_RADIO \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x813, METHOD_BUFFERED, FILE_READ_DATA)
#define IOCTL_MARCODROP_AX101_STOP_RADIO \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x814, METHOD_BUFFERED, FILE_WRITE_DATA)
#define IOCTL_MARCODROP_AX101_READ_DIAG_LOG \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x815, METHOD_BUFFERED, FILE_READ_DATA)

#define MARCO_UMDF_PORT_CTL(op) \
    CTL_CODE(FILE_DEVICE_UNKNOWN, (op), METHOD_BUFFERED, FILE_WRITE_DATA)
#define IOCTL_MARCODROP_RENEW_DISCOVERY MARCO_UMDF_PORT_CTL(0x80a)

static const GUID MarcoAx101DiscoveryInterfaceGuid = {
    0x7ff1c64e, 0x227a, 0x4f6f, { 0x98, 0xb1, 0x44, 0x78, 0x53, 0x4b, 0xf0, 0xe1 }
};

#pragma pack(push, 4)
enum {
    MarcoUmdfRadioRecordMagic3 = 'A',
    MarcoUmdfRadioRecordVersion = 10
};
typedef struct {
    READINESS_SAMPLE Before;
    ULONG Stage;
    NTSTATUS BootStatus;
    ULONG AliveVersion;
    USHORT AliveStatus;
    USHORT AliveFlags;
    ULONG UmacMajor;
    ULONG UmacMinor;
    ULONG LmacMajor[2];
    ULONG LmacMinor[2];
    MarcoUmdfInitSummary Init;
    LONG UefiPlatformStatus;
    LONG AcpiPlatformStatus;
    ULONG AcpiPresentMask;
    ULONG AcpiOverrideMask;
    ULONG DsmFunctionMask;
    ULONG MappedAwePages;
    UCHAR LocalMac[6];
    UCHAR PeerMac[6];
    ULONG ReservedPad[2];
    MarcoUmdfRuntimeObservation Runtime;
    MarcoUmdfDiagnostics Diag;
} UMDF_RADIO_SAMPLE;
#pragma pack(pop)

C_ASSERT(sizeof(MarcoUmdfInitSummary) == 92);
C_ASSERT(sizeof(MarcoUmdfRuntimeObservation) == 136);
C_ASSERT(sizeof(MarcoUmdfDiagnostics) == 44);
C_ASSERT(FIELD_OFFSET(UMDF_RADIO_SAMPLE, Init) == 72);
C_ASSERT(FIELD_OFFSET(UMDF_RADIO_SAMPLE, UefiPlatformStatus) == 164);
C_ASSERT(FIELD_OFFSET(UMDF_RADIO_SAMPLE, LocalMac) == 188);
C_ASSERT(FIELD_OFFSET(UMDF_RADIO_SAMPLE, Runtime) == 208);
C_ASSERT(FIELD_OFFSET(UMDF_RADIO_SAMPLE, Diag) == 344);
C_ASSERT(sizeof(UMDF_RADIO_SAMPLE) == 388);
C_ASSERT(sizeof(MarcoUmdfDiagPeerEntry) == 96);
C_ASSERT(sizeof(MarcoUmdfDiagPacketEntry) == 72);
C_ASSERT(sizeof(MarcoUmdfAirDiagLog) == 6176);

typedef struct {
    MARCO_UMDF_ALIVE_IRQ_STATE Irq;
    MarcoUmdfRadioEngine Engine;
    MarcoUmdfDiscoveryLease Lease;
    MarcoUmdfPlatformSnapshot Platform;
    SRWLOCK LeaseLock;
    HANDLE WorkerThread;
    volatile LONG WorkerStop;
    volatile LONG WorkerActive;
    ULONGLONG GenerationSerial;
    READINESS_SAMPLE InitialReadiness;
    UMDF_RADIO_SAMPLE LastSample;
    BOOLEAN D0Active;
} MARCO_UMDF_RADIO_CONTEXT;

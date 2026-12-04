/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include "regulatory_snapshot.h"

/* Device instance property. All integers use little-endian byte order on x64. */
static const DEVPROPKEY MarcoDropAx101IdentityProperty = {
    { 0x0184e21e, 0x2431, 0x4142, { 0x88, 0x5b, 0x28, 0x9e, 0x7e, 0x86, 0xf2, 0xad } }, 2
};

typedef enum _MARCO_FIRMWARE_OBSERVATION {
    MarcoFirmwarePending = 1,
    MarcoFirmwareValidated = 2,
    MarcoFirmwareFileMissing = 3,
    MarcoFirmwareReadFailed = 4,
    MarcoFirmwareRejected = 5,
    MarcoFirmwareHostBuffersPrepared = 6,
    MarcoFirmwareBufferPreparationFailed = 7,
    MarcoBootResourcesUnavailable = 8,
    MarcoDeviceStartFailed = 9,
    MarcoAliveTimedOut = 10,
    MarcoFirmwareAliveReceived = 11,
    MarcoReceiveFailed = 12,
    MarcoDeviceStopUnconfirmed = 13
} MARCO_FIRMWARE_OBSERVATION;

/* One property carries one complete observation. The two timestamps are UTC
 * wall clock times, not proof that the device is presently in D0. */
typedef struct _MARCO_AX101_OBSERVATION_V2 {
    UCHAR Magic[4];
    ULONG Version;
    ULONG SiliconRevision;
    ULONG RadioIdentity;
    LARGE_INTEGER SampleUtcFileTime;
    LARGE_INTEGER ObservedUtcFileTime;
    ULONG Stage;
    NTSTATUS FirmwareStatus;
} MARCO_AX101_OBSERVATION_V2;

C_ASSERT(sizeof(MARCO_AX101_OBSERVATION_V2) == 40);
C_ASSERT(FIELD_OFFSET(MARCO_AX101_OBSERVATION_V2, SampleUtcFileTime) == 16);
C_ASSERT(FIELD_OFFSET(MARCO_AX101_OBSERVATION_V2, ObservedUtcFileTime) == 24);
C_ASSERT(FIELD_OFFSET(MARCO_AX101_OBSERVATION_V2, Stage) == 32);
C_ASSERT(FIELD_OFFSET(MARCO_AX101_OBSERVATION_V2, FirmwareStatus) == 36);

typedef struct _MARCO_AX101_OBSERVATION_V3 {
    MARCO_AX101_OBSERVATION_V2 Base;
    ULONG AliveVersion;
    USHORT AliveStatus;
    USHORT AliveFlags;
    ULONG UmacMajor;
    ULONG UmacMinor;
    ULONG LmacMajor[2];
    ULONG LmacMinor[2];
} MARCO_AX101_OBSERVATION_V3;
C_ASSERT(sizeof(MARCO_AX101_OBSERVATION_V3) == 72);
C_ASSERT(FIELD_OFFSET(MARCO_AX101_OBSERVATION_V3, AliveVersion) == 40);

typedef enum _MARCO_INIT_RESULT {
    MarcoInitNotRun = 0,
    MarcoInitNeedsPlatformNvm = 1,
    MarcoInitExchangeFailed = 2,
    MarcoInitNvmRead = 3
} MARCO_INIT_RESULT;

typedef struct _MARCO_INIT_OBSERVATION {
    ULONG Result;
    NTSTATUS Status;
    ULONG NvmVersion, Channels, TxChains, RxChains;
} MARCO_INIT_OBSERVATION;
typedef struct _MARCO_AX101_OBSERVATION_V4 {
    MARCO_AX101_OBSERVATION_V3 Prior;
    MARCO_INIT_OBSERVATION Init;
} MARCO_AX101_OBSERVATION_V4;
C_ASSERT(sizeof(MARCO_AX101_OBSERVATION_V4) == 96);
C_ASSERT(FIELD_OFFSET(MARCO_AX101_OBSERVATION_V4, Init) == 72);

typedef struct _MARCO_ANTENNA_OBSERVATION {
    ULONG AppliedTxChains;
    NTSTATUS Status;
} MARCO_ANTENNA_OBSERVATION;
typedef struct _MARCO_AX101_OBSERVATION_V5 {
    MARCO_AX101_OBSERVATION_V4 Prior;
    MARCO_ANTENNA_OBSERVATION Antenna;
    ULONG BtModules;
    NTSTATUS BtStatus;
    ULONG SocXtalUs;
    NTSTATUS SocStatus;
} MARCO_AX101_OBSERVATION_V5;
C_ASSERT(sizeof(MARCO_AX101_OBSERVATION_V5) == 120);
C_ASSERT(FIELD_OFFSET(MARCO_AX101_OBSERVATION_V5, Antenna) == 96);
C_ASSERT(FIELD_OFFSET(MARCO_AX101_OBSERVATION_V5, SocXtalUs) == 112);
typedef struct _MARCO_AX101_OBSERVATION_V6 {
    MARCO_AX101_OBSERVATION_V5 Prior;
    NTSTATUS CurrentMccStatus;
    MarcoCurrentRegulatory CurrentMcc;
} MARCO_AX101_OBSERVATION_V6;
C_ASSERT(FIELD_OFFSET(MARCO_AX101_OBSERVATION_V6, CurrentMccStatus) == 120);
C_ASSERT(FIELD_OFFSET(MARCO_AX101_OBSERVATION_V6, CurrentMcc) == 124);
C_ASSERT(sizeof(MARCO_AX101_OBSERVATION_V6) == 160);

/* A single D0 generation. Counts are saturating; they describe received
 * device notifications, not a peer, a successful TX or a saved file. */
enum { MarcoRuntimeInactive, MarcoRuntimeControl, MarcoRuntimeListening, MarcoRuntimeFault, MarcoRuntimePhy };
enum { MarcoSetupNone, MarcoNoUsableChannel, MarcoPlatformUnresolved, MarcoPassiveChannelsOnly,
    MarcoAddressUnavailable, MarcoListenerAbiUnavailable, MarcoConfiguring, MarcoPhyAbiUnavailable,
    MarcoCurrentProfileUnavailable };
typedef struct _MARCO_RUNTIME_OBSERVATION {
    ULONG Phase;
    NTSTATUS Status;
    ULONGLONG Generation;
    ULONG IrqRxBatches, Packets, AwdlActions, AwdlIpv6, TxNotifications, RegulatoryChanges;
    ULONG Channel, AllowedSocial20;
    ULONG SetupReason;
    NTSTATUS PlatformStatus;
    ULONG PowerState;
    LONG TemperatureC;
    ULONG DiscoverySubmitted, DiscoveryReclaimed, DiscoverySuccessful, DiscoveryState;
    ULONG PeerRetunes, CrossBandRetunes, DataSubmitted, DataReclaimed;
    ULONG UnicastReported, GroupReported, ConfirmedProbes, SolicitedAnswers, PortBindings, PortBound;
    ULONG BootstrapOpens, TcpHandshakes, TcpSynAckReported, BootstrapActive;
} MARCO_RUNTIME_OBSERVATION;
typedef struct _MARCO_AX101_OBSERVATION_V7 {
    MARCO_AX101_OBSERVATION_V6 Prior;
    UCHAR Runtime[80]; /* frozen binary layout of the v7 runtime fields */
} MARCO_AX101_OBSERVATION_V7;
typedef struct _MARCO_AX101_OBSERVATION_V8 {
    MARCO_AX101_OBSERVATION_V6 Prior;
    MARCO_RUNTIME_OBSERVATION Runtime;
} MARCO_AX101_OBSERVATION_V8;
C_ASSERT(FIELD_OFFSET(MARCO_RUNTIME_OBSERVATION,PeerRetunes)==80);
C_ASSERT(FIELD_OFFSET(MARCO_AX101_OBSERVATION_V8,Runtime)==160);
C_ASSERT(sizeof(MARCO_AX101_OBSERVATION_V8)==296);
C_ASSERT(FIELD_OFFSET(MARCO_AX101_OBSERVATION_V7, Runtime) == 160);
C_ASSERT(FIELD_OFFSET(MARCO_RUNTIME_OBSERVATION, Generation) == 8);
C_ASSERT(sizeof(MARCO_AX101_OBSERVATION_V7) == 240);

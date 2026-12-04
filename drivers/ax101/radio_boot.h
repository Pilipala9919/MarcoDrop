/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include "ax_interrupt.h"
#include "alive.h"
#include "identity.h"
#include "pci_state.h"
#include "awdl_peer_buffers.h"
#include "board_policy.h"
#include "awdl_mac.h"
#include "runtime_rx.h"
#include "runtime_peer.h"
#include "power_runtime.h"
#include "discovery_control.h"
#include "discovery_radio.h"

struct _MARCO_AX101_BOOT_BUFFERS;
typedef struct _MARCO_RADIO_BOOT {
    MARCO_AX101_IRQ Irq;
    PUCHAR Bar;
    ULONG BarBytes;
    BOOLEAN InterruptResources;
    volatile LONG Cancel;
    BOOLEAN Exposed;
    BOOLEAN NicTouched;
    BOOLEAN IrqArmed;
    BOOLEAN ResetPending;
    USHORT PostedRx;
    MARCO_INIT_OBSERVATION Init;
    MARCO_ANTENNA_OBSERVATION Antenna;
    ULONG BtModules;
    NTSTATUS BtStatus;
    ULONG SocXtalUs;
    NTSTATUS SocStatus;
    NTSTATUS CurrentMccStatus;
    MarcoCurrentRegulatory CurrentMcc;
    MARCO_RUNTIME_OBSERVATION Runtime;
    MARCO_DISCOVERY_LEASE DiscoveryLease;
    MarcoDiscoveryRadioTx DiscoveryTx;
    MarcoBoardPolicy Policy;
    MarcoAwdlPhyState Phy;
    MarcoPowerRuntime Power;
    MarcoAwdlMacState Mac;
    MarcoAwdlRxFilter Filter;
    MarcoHeardPeer HeardPeer;
    ULONGLONG ClockStamp;
    ULONG ClockGp2;
    UCHAR HomeChannel, HomeClass;
    BOOLEAN ClockTried, FollowChange;
    ULONGLONG CommandDeadline;
    UCHAR PendingGroup, PendingOp, PendingSeq;
    BOOLEAN ActivePolicy, FirstDrain;
    MARCO_AWDL_PEER_BUFFERS PeerBuffers;
    struct _MARCO_GEN3_BOOT *Control;
    struct _MARCO_RX_QUEUE *Rx;
} MARCO_RADIO_BOOT;

BOOLEAN MarcoReadBusState(WDFDEVICE Device, MarcoAx101PciState *State);
NTSTATUS MarcoResetPciFunction(WDFDEVICE Device);
NTSTATUS MarcoRunRadioBoot(WDFDEVICE Device, MARCO_RADIO_BOOT *Radio,
    WDFDMAENABLER Enabler, ULONG Revision, const struct _MARCO_AX101_BOOT_BUFFERS *Payloads,
    const MarcoAx101FirmwareLayout *Layout, ULONGLONG generation, MarcoAx101AliveInfo *Alive, MARCO_FIRMWARE_OBSERVATION *Stage);
NTSTATUS MarcoStopRadioBoot(WDFDEVICE Device, MARCO_RADIO_BOOT *Radio);
ULONGLONG MarcoPeerWindowUntil(const MARCO_RADIO_BOOT *radio,ULONGLONG now,BOOLEAN group);
NTSTATUS MarcoServiceRadio(MARCO_RADIO_BOOT *radio);
void MarcoStartRuntime(WDFDEVICE device, MARCO_RADIO_BOOT *radio, const MarcoInitState *init,
    const MarcoAx101FirmwareLayout *layout, ULONGLONG generation);
void MarcoRadioFault(MARCO_RADIO_BOOT *radio, NTSTATUS reason);

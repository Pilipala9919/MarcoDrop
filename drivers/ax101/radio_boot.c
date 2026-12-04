/* SPDX-License-Identifier: GPL-3.0-only */
#include "radio_boot.h"
#include "gen3_boot.h"
#include "board_platform.h"

#include "radio_boot_wait.h"

NTSTATUS MarcoStopRadioBoot(WDFDEVICE device, MARCO_RADIO_BOOT *radio)
{
    NTSTATUS status = STATUS_SUCCESS;
    MarcoDiscoveryEndGeneration(&radio->DiscoveryLease);
    MarcoForgetHeardPeer(&radio->HeardPeer,&radio->Filter);
    if (radio->IrqArmed) {
        MarcoIrqDisarm(&radio->Irq);
        radio->IrqArmed = FALSE;
    }
    if (radio->NicTouched || radio->Exposed) {
        MarcoAx101PciState bus;
        if (radio->ResetPending) return STATUS_DEVICE_HUNG;
        if (!MarcoReadBusState(device, &bus) || !bus.memoryEnabled || !radio->Bar)
            status = STATUS_DEVICE_NOT_READY;
        else if (radio->Exposed)
            status = MarcoGen3Quiesce(radio->Bar, radio->BarBytes);
        else
            status = MarcoGen3StopBeforeDma(radio->Bar, radio->BarBytes);
        if (status != STATUS_SUCCESS && radio->Exposed) {
            /* PCI command.BusMaster=0 and PCIe Transactions Pending=0 alone
             * cannot prove that a posted DMA write has completed. A completed
             * function reset is the recovery fence if the NIC won't stop. */
            status = MarcoResetPciFunction(device);
            if (status == STATUS_PENDING) {
                radio->ResetPending = TRUE;
                status = STATUS_DEVICE_HUNG;
            }
            /* Common buffers and their metadata remain children of the DMA
             * enabler. Never reuse their storage while the NIC can own it. */
            if (status != STATUS_SUCCESS) return status;
        }
    }
    /* Unexposed host buffers can be released even if cold-clock cleanup failed.
     * Keep the ownership receipt until a later stop confirms cleanup. */
    if (status == STATUS_SUCCESS) radio->NicTouched = FALSE;
    radio->Exposed = FALSE;
    MarcoPeerBuffersDestroy(&radio->PeerBuffers);
    if (radio->Control) { MarcoGen3Release(radio->Control); radio->Control = NULL; }
    if (radio->Rx) { MarcoRxRelease(radio->Rx); radio->Rx = NULL; }
    return status;
}

#if !defined(MARCO_AX101_ALIVE_ONLY)
static NTSTATUS DrainInitAndRepost(MARCO_RADIO_BOOT *radio, MarcoInitState *state)
{
    USHORT producer;
    NTSTATUS status = MarcoRxDrainInit(radio->Rx, state);
    if (status != STATUS_SUCCESS) return status;
    producer = MarcoRxProducer(radio->Rx);
    if (producer != radio->PostedRx) {
        status = MarcoGen3PostRx(radio->Bar, radio->BarBytes, producer);
        if (status == STATUS_SUCCESS) radio->PostedRx = producer;
    }
    return status;
}

#include "pnvm_boot.h"

static NTSTATUS RunInitExchange(MARCO_RADIO_BOOT *radio, MarcoInitState *state, unsigned completions)
{
    /* Bound the entire exchange even if the card sends unrelated traffic.
     * The init-complete notification and the second ACK may be coalesced. */
    const LONGLONG deadline = (LONGLONG)KeQueryInterruptTime() + 4 * 1000 * 10000;
    for (;;) {
        NTSTATUS status;
        ULONG events = 0;
        if (Cancelled(radio)) return STATUS_CANCELLED;
        if ((LONGLONG)KeQueryInterruptTime() >= deadline) return STATUS_IO_TIMEOUT;
        status = DrainInitAndRepost(radio, state);
        if (status != STATUS_SUCCESS) return status;
        if (!MarcoGen3ConfirmInit(radio->Control, state)) return STATUS_DEVICE_PROTOCOL_ERROR;
        if (state->acknowledged == completions) return STATUS_SUCCESS;
        if (state->submitted == state->acknowledged &&
            (state->submitted < MarcoInitGetNvm || state->initComplete)) {
            if (Cancelled(radio)) return STATUS_CANCELLED;
            status = MarcoGen3SendInit(radio->Bar, radio->BarBytes, radio->Control, state);
            if (status != STATUS_SUCCESS) return status;
        }
        status = MarcoIrqWait(&radio->Irq, deadline, &events);
        if (status == STATUS_TIMEOUT) return STATUS_IO_TIMEOUT;
        if (status != STATUS_SUCCESS) return status;
        if (events & MarcoIrqError) return STATUS_DEVICE_HARDWARE_ERROR;
        if (events & MarcoIrqRfKill) return STATUS_DEVICE_POWERED_OFF;
    }
}

#endif

NTSTATUS MarcoRunRadioBoot(WDFDEVICE device, MARCO_RADIO_BOOT *radio,
    WDFDMAENABLER enabler, ULONG revision, const MARCO_AX101_BOOT_BUFFERS *payloads,
    const MarcoAx101FirmwareLayout *layout, ULONGLONG generation, MarcoAx101AliveInfo *alive, MARCO_FIRMWARE_OBSERVATION *stage)
{
    MarcoAx101PciState bus;
    NTSTATUS status;
    *stage = MarcoBootResourcesUnavailable;
    if (radio->NicTouched || radio->Exposed || radio->Control || radio->Rx) return STATUS_INVALID_DEVICE_STATE;
    RtlZeroMemory(&radio->Init, sizeof(radio->Init));
    RtlZeroMemory(&radio->Antenna, sizeof(radio->Antenna));
    radio->BtModules = 0; radio->BtStatus = STATUS_SUCCESS;
    radio->SocXtalUs = 0; radio->SocStatus = STATUS_SUCCESS;
    radio->CurrentMccStatus = STATUS_SUCCESS;
    RtlZeroMemory(&radio->CurrentMcc, sizeof(radio->CurrentMcc));
    RtlZeroMemory(&radio->Runtime, sizeof(radio->Runtime));
    MarcoBoardPolicyRevoke(&radio->Policy);
    RtlZeroMemory(&radio->Phy,sizeof(radio->Phy));
    RtlZeroMemory(&radio->Mac,sizeof(radio->Mac));
    RtlZeroMemory(&radio->Power,sizeof(radio->Power));
    /* This path must never reset metadata for a device-owned DMA slot. */
    RtlZeroMemory(&radio->DiscoveryTx,sizeof(radio->DiscoveryTx));
    RtlZeroMemory(&radio->HeardPeer,sizeof(radio->HeardPeer));
    RtlZeroMemory(&radio->Filter,sizeof(radio->Filter));
    radio->CommandDeadline = 0;
    radio->ActivePolicy = radio->FirstDrain = FALSE;
    RtlZeroMemory(alive, sizeof(*alive));
    if (Cancelled(radio)) return STATUS_CANCELLED;
    if (!radio->InterruptResources || !MarcoIrqBootPairConnected(&radio->Irq) ||
        !MarcoReadBusState(device, &bus) || !bus.memoryEnabled || !bus.busMaster || !bus.twoVectorMsix)
        return STATUS_DEVICE_CONFIGURATION_ERROR;
    status = MarcoRxCreate(enabler, &radio->Rx);
    if (status != STATUS_SUCCESS) return status;
    status = MarcoGen3Prepare(enabler, revision, payloads, radio->Rx, &radio->Control);
    if (status != STATUS_SUCCESS || Cancelled(radio)) return status == STATUS_SUCCESS ? STATUS_CANCELLED : status;
    *stage = MarcoDeviceStartFailed;
    status = MarcoGen3PrepareNic(radio->Bar, radio->BarBytes, &radio->NicTouched);
    if (status != STATUS_SUCCESS) return status;
    if (Cancelled(radio)) return STATUS_CANCELLED;
    status = MarcoIrqArm(&radio->Irq);
    if (status != STATUS_SUCCESS) return status;
    radio->IrqArmed = TRUE;
    if (Cancelled(radio)) return STATUS_CANCELLED;
    status = MarcoGen3Start(radio->Bar, radio->BarBytes, radio->Control, &radio->Exposed);
    if (status != STATUS_SUCCESS) return status;
    *stage = MarcoReceiveFailed;
    status = ReceiveAlive(radio, layout->aliveNotificationVersion, alive);
#if defined(MARCO_AX101_ALIVE_ONLY)
    UNREFERENCED_PARAMETER(generation);
    if (status == STATUS_SUCCESS) *stage = MarcoFirmwareAliveReceived;
    /* The caller stops the device before publishing a successful observation. */
#else
    if (status == STATUS_SUCCESS) {
        MarcoInitState init = {0};
        *stage = MarcoFirmwareAliveReceived;
        radio->Init.Status = RunOptionalPnvm(radio, &init, layout, alive);
        if (radio->Init.Status != STATUS_SUCCESS) {
            radio->Init.Result = MarcoInitNeedsPlatformNvm;
        } else {
            radio->Init.Status = RunInitExchange(radio, &init, MarcoInitTxAntenna);
            radio->Init.Result = radio->Init.Status == STATUS_SUCCESS ? MarcoInitNvmRead : MarcoInitExchangeFailed;
            if (radio->Init.Result == MarcoInitNvmRead) {
                radio->Init.NvmVersion = init.nvmVersion;
                radio->Init.Channels = init.channelCount;
                radio->Init.TxChains = init.txChains;
                radio->Init.RxChains = init.rxChains;
                init.allowedTxAntennas = layout->txAntennaVersion == 1 && layout->hasPhySku ? layout->imageTxAntennas : 0;
                radio->Antenna.Status = (init.txChains & init.allowedTxAntennas) ?
                    RunInitExchange(radio, &init, MarcoInitBluetoothCoex) : STATUS_NOT_SUPPORTED;
                if (radio->Antenna.Status == STATUS_SUCCESS) {
                    radio->Antenna.AppliedTxChains = init.txChains & init.allowedTxAntennas;
                    /* Intel mvm/coex.c: normal BT arbitration, sync2SCO,
                     * high-band retention and MPLUT only when advertised. */
                    if (layout->btConfigVersion == 6 && layout->hasBtCapabilityWord)
                        init.btModules = layout->btMplut ? 0x15 : 0x14;
                    radio->BtStatus = init.btModules ?
                        RunInitExchange(radio, &init, MarcoInitSocLatency) : STATUS_NOT_SUPPORTED;
                    if (radio->BtStatus == STATUS_SUCCESS) {
                        radio->BtModules = init.btModules;
                        /* PCI identity is checked by PrepareHardware. For the pinned SoF
                         * image, transport and firmware must both support this profile. */
                        init.soc7a70Ready = (uint8_t)(revision == 0x430 && layout->socLatencySupport &&
                            layout->socConfigVersion == 2 && layout->scanRequestVersion == 17);
                        radio->SocStatus = init.soc7a70Ready ?
                            RunInitExchange(radio, &init, MarcoInitReadCurrentMcc) : STATUS_NOT_SUPPORTED;
                        if (radio->SocStatus == STATUS_SUCCESS) {
                            radio->SocXtalUs = MarcoSoc7a70XtalUs;
                            /* Intel mvm/ops.c: boot-only NVM probe reads the current LAR
                             * profile before stopping the device, even without an interface. */
                            init.currentMccReady = (uint8_t)(init.nvmLar && layout->larSupport && layout->mccApi &&
                                layout->mcc11ax && layout->mccCmdVersion == 1 && layout->mccReplyVersion == 5);
                            radio->CurrentMccStatus = init.currentMccReady ?
                                RunInitExchange(radio, &init, MarcoInitCommandCount) : STATUS_NOT_SUPPORTED;
                            if (radio->CurrentMccStatus == STATUS_SUCCESS) radio->CurrentMcc = init.regulatory;
                        }
                    }
                }
                /* Leave the transport live only after the actual startup ring
                 * is empty. An uncertain reply cannot transfer q0 ownership. */
                if (!Cancelled(radio) && radio->SocXtalUs && init.submitted == init.acknowledged &&
                    (radio->CurrentMccStatus == STATUS_SUCCESS || radio->CurrentMccStatus == STATUS_NOT_SUPPORTED))
                    MarcoStartRuntime(device,radio,&init,layout,generation);
                /* The dedicated data buffers are published only by the owner
                 * of a confirmed per-peer queue. */
                if (!Cancelled(radio)) {
                    NTSTATUS prepared = MarcoPeerBuffersCreate(enabler, &radio->PeerBuffers);
                    if (!NT_SUCCESS(prepared)) {
                        radio->DiscoveryTx.Qualified = FALSE;
                        DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_ERROR_LEVEL,
                            "MarcoDropAx101: peer ring preparation failed (0x%08lx)\n", (ULONG)prepared);
                    }
                }
            }
        }
    }
#endif
    if (status == STATUS_IO_TIMEOUT) *stage = MarcoAliveTimedOut;
    return status;
}

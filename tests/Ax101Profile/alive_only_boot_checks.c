/* SPDX-License-Identifier: GPL-3.0-only */
/* Exercise the production diagnostic boot and shutdown on the host. The
 * fixture supplies interrupt events and bytes in place of a PCI device. */
#ifndef MARCO_AX101_ALIVE_ONLY
#define MARCO_AX101_ALIVE_ONLY 1
#endif
#if MARCO_AX101_ALIVE_ONLY != 1
#error This test requires the ALIVE-only build.
#endif
#include "boot_wait_fixture.h"

static UCHAR rxToken, controlToken;
static unsigned arms, starts, disarms, coldStops, quiesces, resets, releases;
static unsigned pairChecks, busReads, queueCreates, nicClaims;
static NTSTATUS quiesceResult, resetResult;

BOOLEAN MarcoIrqBootPairConnected(MARCO_AX101_IRQ *irq)
{
    assert(irq == &testRadio.Irq);
    ++pairChecks;
    return scenario != PairDisconnected;
}

BOOLEAN MarcoReadBusState(WDFDEVICE device, MarcoAx101PciState *bus)
{
    (void)device;
    ++busReads;
    memset(bus, 0, sizeof(*bus));
    bus->memoryEnabled = bus->busMaster = bus->twoVectorMsix = 1;
    return TRUE;
}
NTSTATUS MarcoRxCreate(WDFDMAENABLER enabler, MARCO_RX_QUEUE **rx)
{
    (void)enabler;
    ++queueCreates;
    MarcoRxStateInit(&ring);
    head = 0;
    *rx = (MARCO_RX_QUEUE *)&rxToken;
    return STATUS_SUCCESS;
}
NTSTATUS MarcoGen3Prepare(WDFDMAENABLER enabler, ULONG revision,
    const MARCO_AX101_BOOT_BUFFERS *payloads, const MARCO_RX_QUEUE *rx, MARCO_GEN3_BOOT **control)
{
    (void)enabler; (void)payloads;
    assert(revision == 0x430 && rx == testRadio.Rx);
    *control = (MARCO_GEN3_BOOT *)&controlToken;
    return STATUS_SUCCESS;
}
NTSTATUS MarcoGen3PrepareNic(PUCHAR bar, SIZE_T size, BOOLEAN *claimed)
{
    assert(bar == fakeBar && size == sizeof(fakeBar));
    ++nicClaims;
    *claimed = scenario != OwnershipDenied;
    return scenario == OwnershipDenied || scenario == ClockTimeout ? STATUS_IO_TIMEOUT : STATUS_SUCCESS;
}
NTSTATUS MarcoIrqArm(MARCO_AX101_IRQ *irq)
{
    assert(irq == &testRadio.Irq && testRadio.NicTouched);
    ++arms;
    irq->Active = 1;
    return STATUS_SUCCESS;
}
NTSTATUS MarcoGen3Start(PUCHAR bar, SIZE_T size, MARCO_GEN3_BOOT *control, BOOLEAN *exposed)
{
    assert(bar == fakeBar && size == sizeof(fakeBar) && control == testRadio.Control && testRadio.IrqArmed);
    ++starts;
    *exposed = TRUE;
    return STATUS_SUCCESS;
}
void MarcoDiscoveryEndGeneration(MARCO_DISCOVERY_LEASE *lease) { assert(lease == &testRadio.DiscoveryLease); }
void MarcoIrqDisarm(MARCO_AX101_IRQ *irq) { assert(irq == &testRadio.Irq); ++disarms; }
NTSTATUS MarcoGen3Quiesce(PUCHAR bar, SIZE_T size)
{
    assert(bar == fakeBar && size == sizeof(fakeBar) && !testRadio.IrqArmed && testRadio.Exposed);
    ++quiesces;
    return quiesceResult;
}
NTSTATUS MarcoGen3StopBeforeDma(PUCHAR bar, SIZE_T size)
{
    assert(bar == fakeBar && size == sizeof(fakeBar) && testRadio.NicTouched && !testRadio.Exposed);
    ++coldStops;
    return quiesceResult;
}
NTSTATUS MarcoResetPciFunction(WDFDEVICE device) { (void)device; ++resets; return resetResult; }
void MarcoPeerBuffersDestroy(MARCO_AWDL_PEER_BUFFERS *buffers)
{
    assert(!testRadio.Exposed && !buffers->Tfd && !buffers->ByteCount && !buffers->Commands && !buffers->Bodies);
}
void MarcoGen3Release(MARCO_GEN3_BOOT *control) { assert(!testRadio.Exposed && control == testRadio.Control); ++releases; }
void MarcoRxRelease(MARCO_RX_QUEUE *rx) { assert(!testRadio.Exposed && rx == testRadio.Rx); ++releases; }

/* No PNVM, post-ALIVE initialization, runtime, or peer allocation functions
 * are supplied. Any dependency on those paths prevents this test linking. */
#include "../../drivers/ax101/radio_boot.c"

static void CheckBoot(enum Scenario test, NTSTATUS expected, MARCO_FIRMWARE_OBSERVATION expectedStage)
{
    MarcoAx101FirmwareLayout layout = {0};
    MarcoAx101AliveInfo reply;
    MARCO_FIRMWARE_OBSERVATION stage;
    scenario = test;
    memset(&testRadio, 0, sizeof(testRadio));
    testRadio.Bar = fakeBar;
    testRadio.BarBytes = sizeof(fakeBar);
    testRadio.InterruptResources = test != NoVectors;
    arms = starts = waits = posts = drains = disarms = coldStops = quiesces = resets = releases = 0;
    pairChecks = busReads = queueCreates = nicClaims = 0;
    now = bootStart;
    longestWaitAfterPost = 0;
    layout.aliveNotificationVersion = 6;
    assert(MarcoRunRadioBoot(NULL, &testRadio, NULL, 0x430, NULL, &layout, 1, &reply, &stage) == expected);
    assert(stage == expectedStage && testRadio.Runtime.Generation == 0 && !testRadio.DiscoveryTx.Qualified);
    assert(longestWaitAfterPost <= 20 * 10000);
    if (test == NoVectors || test == PairDisconnected) {
        assert(!busReads && !queueCreates && !nicClaims && !resets);
        if (test == PairDisconnected) assert(pairChecks == 1);
        assert(!arms && !starts && !posts && !drains && !waits && !reply.status);
        assert(!testRadio.Control && !testRadio.Rx && !testRadio.Exposed && !testRadio.NicTouched);
        return;
    }
    if (test == OwnershipDenied || test == ClockTimeout) {
        assert(testRadio.NicTouched == (test == ClockTimeout) && !arms && !starts && !posts && !drains && !waits);
        assert(!testRadio.Exposed && !testRadio.IrqArmed && !reply.status);
        return;
    }
    assert(arms == 1 && starts == 1);
    if (test == GoodReply || test == SilentCompletion) {
        assert(drains == (test == GoodReply ? 1u : 2u) && reply.status == 0xcafe && reply.lmacMajor[0] == 41 &&
               reply.umacMajor == 17 && reply.needsPnvm && reply.hasOemSku);
    } else {
        assert(reply.status != 0xcafe);
        if (test == BadReply || test == RfKillAtSample) assert(drains == 1);
        else if (test == CancelInQueueRead || test == ErrorInQueueRead || test == StaleCompletion) assert(drains == 2);
        else if (test == SilentEmpty) assert(drains && waits <= 102 && now == bootStart + 2 * 1000 * 10000);
        else if (test == ExpiredReply) assert(!drains && posts == 1 && head == 1);
        else assert(!drains && !posts);
    }
}

static void CheckShutdown(void)
{
    assert(MarcoStopRadioBoot(NULL, &testRadio) == STATUS_SUCCESS);
    assert(disarms == 1 && quiesces == 1 && !resets && releases == 2);
    assert(!coldStops);
    assert(!testRadio.Exposed && !testRadio.IrqArmed && !testRadio.Rx && !testRadio.Control);
}

int main(void)
{
    MarcoAx101FirmwareLayout layout = {0};
    MarcoAx101AliveInfo reply;
    MARCO_FIRMWARE_OBSERVATION stage;
    CheckBoot(NoVectors, STATUS_DEVICE_CONFIGURATION_ERROR, MarcoBootResourcesUnavailable);
    CheckBoot(PairDisconnected, STATUS_DEVICE_CONFIGURATION_ERROR, MarcoBootResourcesUnavailable);
    CheckBoot(OwnershipDenied, STATUS_IO_TIMEOUT, MarcoDeviceStartFailed);
    assert(MarcoStopRadioBoot(NULL,&testRadio) == STATUS_SUCCESS);
    assert(!coldStops && !quiesces && !resets && !disarms && releases == 2);

    CheckBoot(ClockTimeout, STATUS_IO_TIMEOUT, MarcoDeviceStartFailed);
    quiesceResult = STATUS_IO_TIMEOUT;
    assert(MarcoStopRadioBoot(NULL,&testRadio) == STATUS_IO_TIMEOUT);
    assert(coldStops == 1 && !quiesces && !resets && !disarms && releases == 2);
    assert(testRadio.NicTouched && !testRadio.Rx && !testRadio.Control);
    assert(MarcoRunRadioBoot(NULL,&testRadio,NULL,0x430,NULL,&layout,2,&reply,&stage) == STATUS_INVALID_DEVICE_STATE);
    quiesceResult = STATUS_SUCCESS;
    assert(MarcoStopRadioBoot(NULL,&testRadio) == STATUS_SUCCESS);
    assert(coldStops == 2 && !testRadio.NicTouched && releases == 2);

    CheckBoot(GoodReply, STATUS_SUCCESS, MarcoFirmwareAliveReceived);
    CheckShutdown();
    CheckBoot(IrqTimeout, STATUS_IO_TIMEOUT, MarcoAliveTimedOut);
    CheckShutdown();
    CheckBoot(IrqFailure, STATUS_DEVICE_HARDWARE_ERROR, MarcoReceiveFailed);
    CheckShutdown();
    CheckBoot(CancelWhileWaiting, STATUS_CANCELLED, MarcoReceiveFailed);
    CheckShutdown();
    CheckBoot(BadReply, STATUS_DEVICE_HARDWARE_ERROR, MarcoReceiveFailed);
    CheckShutdown();
    CheckBoot(SilentCompletion, STATUS_SUCCESS, MarcoFirmwareAliveReceived);
    CheckShutdown();
    CheckBoot(SilentEmpty, STATUS_IO_TIMEOUT, MarcoAliveTimedOut);
    CheckShutdown();
    CheckBoot(ExpiredReply, STATUS_IO_TIMEOUT, MarcoAliveTimedOut);
    CheckShutdown();
    CheckBoot(RxWithoutReady, STATUS_IO_TIMEOUT, MarcoAliveTimedOut);
    CheckShutdown();
    CheckBoot(StaleCompletion, STATUS_DEVICE_PROTOCOL_ERROR, MarcoReceiveFailed);
    CheckShutdown();
    CheckBoot(CancelInQueueRead, STATUS_CANCELLED, MarcoReceiveFailed);
    CheckShutdown();
    CheckBoot(RfKillAtSample, STATUS_DEVICE_POWERED_OFF, MarcoReceiveFailed);
    CheckShutdown();
    CheckBoot(ErrorInQueueRead, STATUS_DEVICE_HARDWARE_ERROR, MarcoReceiveFailed);
    CheckShutdown();

    /* An ALIVE packet does not establish quiescence or permission to free the buffers. */
    CheckBoot(GoodReply, STATUS_SUCCESS, MarcoFirmwareAliveReceived);
    quiesceResult = STATUS_DEVICE_NOT_READY;
    resetResult = STATUS_DEVICE_HARDWARE_ERROR;
    assert(MarcoStopRadioBoot(NULL, &testRadio) == resetResult);
    assert(resets == 1 && testRadio.Exposed && testRadio.Rx && testRadio.Control && !releases);
    resetResult = STATUS_SUCCESS;
    assert(MarcoStopRadioBoot(NULL, &testRadio) == STATUS_SUCCESS);
    assert(resets == 2 && !testRadio.Exposed && releases == 2 && !testRadio.Rx && !testRadio.Control);
    puts("ALIVE-only boot: signaled and silent q0 completions, stale/missing data, cancellation, faults and device-stop checks passed (mock PCI/IRQ).");
    return 0;
}

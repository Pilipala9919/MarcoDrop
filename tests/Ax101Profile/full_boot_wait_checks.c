/* SPDX-License-Identifier: GPL-3.0-only */
/* Exercise the pre-init ALIVE wait exactly as built into the full KMDF driver.
 * Post-ALIVE initialization is outside this test and intentionally not linked. */
#ifdef MARCO_AX101_ALIVE_ONLY
#error This test requires the full driver configuration.
#endif
#include "boot_wait_fixture.h"
#include "../../drivers/ax101/radio_boot_wait.h"

static int CheckWait(enum Scenario test, NTSTATUS expected, unsigned expectedDrains)
{
    MarcoAx101AliveInfo reply = {0};
    NTSTATUS result;
    scenario = test;
    memset(&testRadio, 0, sizeof(testRadio));
    testRadio.Bar = fakeBar;
    testRadio.BarBytes = sizeof(fakeBar);
    testRadio.Rx = (MARCO_RX_QUEUE *)&ring;
    testRadio.Exposed = testRadio.IrqArmed = TRUE;
    testRadio.Irq.Active = 1;
    MarcoRxStateInit(&ring);
    head = waits = posts = drains = 0;
    now = bootStart;
    longestWaitAfterPost = 0;

    result = ReceiveAlive(&testRadio, 6, &reply);
    if (result != expected || posts != 1 || drains != expectedDrains || longestWaitAfterPost > 20 * 10000 ||
        (expected == STATUS_SUCCESS ?
            (reply.status != 0xcafe || reply.lmacMajor[0] != 41 || reply.umacMajor != 17) :
            (reply.status || reply.lmacMajor[0] || reply.umacMajor))) {
        fprintf(stderr, "Full boot wait scenario %d: status 0x%08lx, q0 posts %u, drains %u, ALIVE 0x%04x\n",
            (int)test, (unsigned long)result, posts, drains, (unsigned)reply.status);
        return 0;
    }
    return 1;
}

int main(void)
{
    int failures = 0;
    failures += !CheckWait(SilentCompletion, STATUS_SUCCESS, 2);
    failures += !CheckWait(CancelOnSignaledRx, STATUS_CANCELLED, 1);
    failures += !CheckWait(ErrorOnSignaledRx, STATUS_DEVICE_HARDWARE_ERROR, 1);
    failures += !CheckWait(RfKillAtSample, STATUS_DEVICE_POWERED_OFF, 1);
    if (failures) return 1;
    puts("Full boot ALIVE wait: silent q0 completion, pending RF kill, cancellation and fatal IRQ checks passed (mock PCI/IRQ).");
    return 0;
}

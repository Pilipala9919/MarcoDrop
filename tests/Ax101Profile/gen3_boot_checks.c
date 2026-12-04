/* SPDX-License-Identifier: GPL-3.0-only */
#include "../../drivers/ax101/gen3_boot_layout.h"
#include <assert.h>
#include <stdio.h>

/* Fixed-register model of this one device. Compile the production sequence
 * itself, replacing only WDK accessors and time; no access to local hardware. */
typedef uint32_t ULONG, *PULONG;
typedef uint64_t ULONGLONG;
typedef int64_t LONGLONG;
typedef struct { int64_t QuadPart; } LARGE_INTEGER;
typedef uint8_t BOOLEAN, *PUCHAR;
typedef uint16_t USHORT;
typedef size_t SIZE_T;
typedef int NTSTATUS;
#define MAXULONG UINT32_MAX
#define KernelMode 0
#define TRUE 1
#define FALSE 0
#define NT_SUCCESS(s) ((s)>=0)
enum { STATUS_SUCCESS = 0, STATUS_DEVICE_NOT_CONNECTED = -1, STATUS_DEVICE_CONFIGURATION_ERROR = -2,
       STATUS_IO_TIMEOUT = -3, STATUS_DEVICE_POWERED_OFF = -4, STATUS_INVALID_PARAMETER = -5,
       STATUS_DEVICE_BUSY = -6, Context = 0 };
typedef struct {
    uint64_t Objects[1], Iml;
    ULONG RawRevision;
} MARCO_GEN3_BOOT;
static uint64_t Logical(uint64_t handle) { return handle; }
static uint32_t registers[0x3000/4];
static uint64_t ticks;
static int claimDenied, revokeOnReset, noClock, noMasterAck, imlDelay, barrierCount, cpuReleases, doorbells;
static ULONG writes[64], writtenValues[64];
static ULONGLONG writtenAt[64];
static int coldOnly, delayedClockReads, holdStopReset, keepInitOnStop, keepRequestOnStop;
static int keepOwnershipOnStop, ignoreInitClear, mailboxFailure, mailboxReads;
static int loseOwnerAtStopAck, unavailableStopAck;
static ULONG simulatedSbConfig;
static unsigned sbReads, gp2Delay;
static size_t writeCount;
static PUCHAR bar(void) { return (PUCHAR)registers; }
static void checkColdAccess(size_t offset);
static void modelWrite(PULONG p, ULONG value)
{
    size_t offset = (size_t)((PUCHAR)p - bar());
    assert(offset < sizeof(registers) && !(offset & 3) && writeCount < 64);
    if (coldOnly) checkColdAccess(offset);
    writtenValues[writeCount] = value;
    writtenAt[writeCount] = ticks;
    writes[writeCount++] = (ULONG)offset;
    switch (offset) {
    case 0: *p = claimDenied ? (value & ~0x400000u) : value; return;
    case 0x20:
        if (value & 0x80) {
            int stopping = (value & 0x200) != 0;
            ULONG retained = registers[0x24/4] & 0x08000000u; /* physical RF switch */
            if (!stopping || !keepOwnershipOnStop) registers[0] &= ~0x400000u;
            if (stopping && keepInitOnStop) retained |= 4;
            if (stopping && keepRequestOnStop) retained |= 8;
            registers[0x24/4] = retained;
            *p = stopping && holdStopReset ? value : 0;
            if (revokeOnReset) claimDenied = 1;
            return;
        }
        *p = noMasterAck ? value : (value | 0x100); return;
    case 0x24:
        *p = value;
        if (ignoreInitClear) *p |= 4;
        if ((*p & 4) && !noClock && !delayedClockReads) *p |= 1;
        return;
    case 0x2808: *p &= ~value; return;
    case 0x44c:
        if (registers[0x444/4] == 0x03d05c44 && value == 1) ++cpuReleases;
        break;
    case 0x1c80: ++doorbells; break;
    default: break;
    }
    *p = value;
}
static ULONG modelRead(PULONG p)
{
    size_t offset = (size_t)((PUCHAR)p - bar());
    if (coldOnly) checkColdAccess(offset);
    if (offset == 0x88 && ++mailboxReads == mailboxFailure) return UINT32_MAX;
    if (offset == 0x20 && (*p & 0x300) == 0x300) {
        if (loseOwnerAtStopAck) registers[0] &= ~0x400000u;
        if (unavailableStopAck) return UINT32_MAX;
    }
    if (offset == 0x24 && (*p & 4) && delayedClockReads > 0 &&
        --delayedClockReads == 0 && !noClock) *p |= 1;
    if (p == &registers[0x450/4] && registers[0x448/4] == 0x03d03088) {
        assert((registers[0x24/4] & 0x19) == 9); /* MAC awake and access held */
        ++sbReads;
        return simulatedSbConfig;
    }
    if (p == &registers[0x450/4] && registers[0x448/4]==0x03d02c68) {
        assert((registers[0x24/4]&0x19)==9);
        ticks+=gp2Delay;
        return 0xfffffffeu; /* a real wrapping device clock is not a removal sentinel */
    }
    if (p == &registers[0x2808/4] && cpuReleases && --imlDelay == 0) *p |= 2;
    return *p;
}
#define READ_REGISTER_ULONG(p) modelRead(p)
#define WRITE_REGISTER_ULONG(p,v) modelWrite(p,v)
static void modelWriteByte(PUCHAR p, uint8_t value)
{
    assert(!coldOnly); /* cold-clock preparation does not arm the interrupt timer */
    *p = value;
}
#define WRITE_REGISTER_UCHAR(p,v) modelWriteByte(p,v)
#define KeMemoryBarrier() ((void)++barrierCount)
static ULONGLONG KeQueryInterruptTimePrecise(ULONGLONG *c) { *c = ++ticks; return ticks; }
static void KeStallExecutionProcessor(ULONG us) { ticks += us*10; }
static int KeDelayExecutionThread(int mode, int alertable, LARGE_INTEGER *delay)
{ (void)mode; (void)alertable; ticks += (uint64_t)-delay->QuadPart; return 0; }
#include "../../drivers/ax101/gen3_boot_hw.h"

static void checkColdAccess(size_t offset)
{
    /* No interrupt unmask/ack, queues, peripheral window, context or CPU run. */
    switch (offset) {
    case HwRevision: case RfId: case HwIf: case MailboxSet: case ResetReg:
    case ChickenBits: case HpetDebug: case Gio: case GpControl: return;
    default: assert(!"unexpected hardware access before firmware");
    }
}

static void resetModel(void)
{
    memset(registers, 0, sizeof(registers));
    claimDenied = revokeOnReset = noClock = noMasterAck = barrierCount = cpuReleases = doorbells = 0;
    imlDelay = 3; ticks = 0; writeCount = 0; simulatedSbConfig = 0; sbReads = 0;
    coldOnly = delayedClockReads = holdStopReset = keepInitOnStop = keepRequestOnStop = 0;
    keepOwnershipOnStop = ignoreInitClear = mailboxFailure = mailboxReads = 0;
    loseOwnerAtStopAck = unavailableStopAck = 0;
    registers[0x28/4] = 0x430; registers[0x9c/4] = 0x10c000;
    registers[0x24/4] = 0x08000000; registers[0x450/4] = 1u << 31;
}
/* Start with the six readiness levels observed from the real AX101 in D0.
 * Everything that happens after this starting state is simulated. */
static void coldModel(void)
{
    resetModel();
    coldOnly = 1;
    assert(registers[HwIf / 4] == 0 && registers[GpControl / 4] == 0x08000000);
}

static void verifyColdClock(void)
{
    static const ULONG coldWrites[] = {
        HwIf, MailboxSet, ResetReg, HwIf, MailboxSet, ChickenBits, HpetDebug, HwIf, Gio, GpControl
    };
    BOOLEAN claimed;
    int failOn;
    size_t begin;
    coldModel();
    delayedClockReads = 3;
    assert(PrepareColdClock(bar(), sizeof(registers), &claimed) == STATUS_SUCCESS && claimed);
    assert(!delayedClockReads && (registers[GpControl / 4] & 0xd) == 5);
    assert(writeCount == sizeof(coldWrites) / sizeof(coldWrites[0]) && !memcmp(writes, coldWrites, sizeof(coldWrites)));
    assert((writtenValues[0] & 0x400000u) && (writtenValues[2] & 0x80u) && (writtenValues[3] & 0x400000u));
    assert(writtenAt[3] >= writtenAt[2] + 60000);
    begin = writeCount;
    assert(MarcoGen3StopBeforeDma(bar(), sizeof(registers)) == STATUS_SUCCESS);
    assert(writes[begin] == ResetReg && (writtenValues[begin] & 0x200) && !(writtenValues[begin] & 0x80));
    assert(writes[begin + 1] == ResetReg && (writtenValues[begin + 1] & 0x80));
    assert(ticks >= writtenAt[begin + 1] + 60000 && !(registers[GpControl / 4] & 0xc));
    assert(!cpuReleases && !doorbells && !sbReads && !barrierCount);

    coldModel(); claimDenied = 1;
    assert(PrepareColdClock(bar(), sizeof(registers), &claimed) == STATUS_IO_TIMEOUT && !claimed && writeCount == 1);
    begin = writeCount;
    assert(MarcoGen3StopBeforeDma(bar(), sizeof(registers)) == STATUS_DEVICE_BUSY && writeCount == begin);
    coldModel(); revokeOnReset = 1;
    assert(PrepareColdClock(bar(), sizeof(registers), &claimed) == STATUS_IO_TIMEOUT && !claimed);
    assert(writeCount == 4 && writes[3] == HwIf);

    /* A handshake can partially complete even though preparation failed. */
    for (failOn = 1; failOn <= 2; ++failOn) {
        coldModel(); mailboxFailure = failOn;
        assert(PrepareColdClock(bar(), sizeof(registers), &claimed) == STATUS_DEVICE_NOT_CONNECTED && claimed);
        assert((registers[HwIf / 4] & 0x400000u) && !registers[ContextAddr / 4]);
        assert(MarcoGen3StopBeforeDma(bar(), sizeof(registers)) == STATUS_SUCCESS);
    }
    coldModel(); noClock = 1;
    assert(PrepareColdClock(bar(), sizeof(registers), &claimed) == STATUS_IO_TIMEOUT && claimed);
    assert((registers[GpControl / 4] & 5) == 4);
    assert(MarcoGen3StopBeforeDma(bar(), sizeof(registers)) == STATUS_SUCCESS);
    coldModel(); registers[RfId / 4] = UINT32_MAX;
    assert(PrepareColdClock(bar(), sizeof(registers), &claimed) == STATUS_DEVICE_NOT_CONNECTED && !claimed && !writeCount);
}

static void verifyColdStopFailures(void)
{
    BOOLEAN claimed;
    size_t begin;
    static const ULONG resetTriggers[] = { 0x2, 0x80 };
    size_t i;
    for (i = 0; i < sizeof(resetTriggers) / sizeof(resetTriggers[0]); ++i) {
        coldModel(); registers[ResetReg / 4] = resetTriggers[i];
        assert(PrepareColdClock(bar(), sizeof(registers), &claimed) == STATUS_DEVICE_BUSY);
        assert(claimed && writeCount == 2 && writes[0] == HwIf && writes[1] == MailboxSet);
    }
    /* Physical AX101 presents NEVO_RESET (0x1) after Intel driver handoff;
     * prepare and stop must proceed while clearing bit 0 from CSR_RESET RMWs. */
    coldModel(); registers[ResetReg / 4] = 0x1;
    assert(PrepareColdClock(bar(), sizeof(registers), &claimed) == STATUS_SUCCESS && claimed);
    assert(writes[2] == ResetReg && writtenValues[2] == 0x80);
    registers[ResetReg / 4] = 0x1;
    begin = writeCount;
    assert(MarcoGen3StopBeforeDma(bar(), sizeof(registers)) == STATUS_SUCCESS);
    assert(writes[begin] == ResetReg && writtenValues[begin] == 0x200);
    coldModel();
    assert(PrepareColdClock(bar(), sizeof(registers), &claimed) == STATUS_SUCCESS && claimed);
    begin = writeCount;
    registers[ResetReg / 4] = 2; /* Avoid replaying FORCE_NMI in STOP_MASTER. */
    assert(MarcoGen3StopBeforeDma(bar(), sizeof(registers)) == STATUS_DEVICE_BUSY && writeCount == begin);
    coldModel();
    assert(PrepareColdClock(bar(), sizeof(registers), &claimed) == STATUS_SUCCESS && claimed);
    begin = writeCount;
    noMasterAck = 1;
    assert(MarcoGen3StopBeforeDma(bar(), sizeof(registers)) == STATUS_IO_TIMEOUT && writeCount == begin + 1);
    assert(writes[begin] == ResetReg && !(writtenValues[begin] & 0x80));
    noMasterAck = 0; holdStopReset = 1;
    assert(MarcoGen3StopBeforeDma(bar(), sizeof(registers)) == STATUS_IO_TIMEOUT);

    coldModel(); loseOwnerAtStopAck = 1;
    assert(PrepareColdClock(bar(), sizeof(registers), &claimed) == STATUS_SUCCESS && claimed);
    begin = writeCount;
    assert(MarcoGen3StopBeforeDma(bar(), sizeof(registers)) == STATUS_DEVICE_BUSY && writeCount == begin + 1);
    coldModel(); unavailableStopAck = 1;
    assert(PrepareColdClock(bar(), sizeof(registers), &claimed) == STATUS_SUCCESS && claimed);
    begin = writeCount;
    assert(MarcoGen3StopBeforeDma(bar(), sizeof(registers)) == STATUS_DEVICE_NOT_CONNECTED && writeCount == begin + 1);

    coldModel(); keepInitOnStop = 1;
    assert(PrepareColdClock(bar(), sizeof(registers), &claimed) == STATUS_SUCCESS && claimed);
    begin = writeCount;
    assert(MarcoGen3StopBeforeDma(bar(), sizeof(registers)) == STATUS_DEVICE_BUSY);
    assert(writeCount == begin + 2 && (registers[GpControl / 4] & 4)); /* Left unowned: no more writes. */
    coldModel(); keepInitOnStop = keepOwnershipOnStop = ignoreInitClear = 1;
    assert(PrepareColdClock(bar(), sizeof(registers), &claimed) == STATUS_SUCCESS && claimed);
    assert(MarcoGen3StopBeforeDma(bar(), sizeof(registers)) == STATUS_IO_TIMEOUT);
    coldModel(); keepRequestOnStop = 1;
    assert(PrepareColdClock(bar(), sizeof(registers), &claimed) == STATUS_SUCCESS && claimed);
    assert(MarcoGen3StopBeforeDma(bar(), sizeof(registers)) == STATUS_IO_TIMEOUT);
    coldModel(); keepInitOnStop = keepOwnershipOnStop = 1;
    assert(PrepareColdClock(bar(), sizeof(registers), &claimed) == STATUS_SUCCESS && claimed);
    assert(MarcoGen3StopBeforeDma(bar(), sizeof(registers)) == STATUS_SUCCESS && !(registers[GpControl / 4] & 0xc));
}

static void verifyBoot(void)
{
    static const ULONG expected[] = {0x24,0x448,0x118,0x11c,0x120,0x124,0x128,0,0x2808,0x444,0x44c,0x24};
    size_t begin;
    BOOLEAN exposed = FALSE, claimed = FALSE;
    MARCO_GEN3_BOOT boot = {{0x9000},0x44000,0x430};
    resetModel();
    assert(MarcoGen3PrepareNic(bar(), sizeof(registers), &claimed) == 0);
    assert(registers[0x444/4] == 0x03d05c00 && registers[0x44c/4] == 1u << 25);
    assert(claimed && !doorbells && !cpuReleases && bar()[4] == 0x40);
    begin = writeCount;
    assert(MarcoGen3Start(bar(), sizeof(registers), &boot, &exposed) == 0);
    assert(exposed && sbReads == 1 && cpuReleases == 1 && !doorbells && barrierCount == 1);
    assert(writeCount-begin == sizeof(expected)/sizeof(expected[0]));
    assert(memcmp(writes+begin, expected, sizeof(expected)) == 0);
    assert(registers[0x118/4] == 0x9000 && registers[0x120/4] == 0x44000 && registers[0x128/4] == 13944);
    assert(MarcoGen3Start(bar(), sizeof(registers), &boot, &exposed) == STATUS_INVALID_PARAMETER);
    assert(MarcoGen3PostRx(bar(), sizeof(registers), 63) == STATUS_INVALID_PARAMETER);
    assert(MarcoGen3PostRx(bar(), sizeof(registers), 4096) == STATUS_INVALID_PARAMETER);
    assert(MarcoGen3PostRx(bar(), sizeof(registers), 64) == 0 && doorbells == 1);
    assert(MarcoGen3Quiesce(bar(), sizeof(registers)) == 0 && (registers[0x20/4] & 0x300) == 0x300);
    resetModel(); claimDenied = 1;
    assert(MarcoGen3PrepareNic(bar(), sizeof(registers), &claimed) == STATUS_IO_TIMEOUT && !claimed && !cpuReleases && writeCount == 1);
    resetModel(); revokeOnReset = 1;
    assert(MarcoGen3PrepareNic(bar(), sizeof(registers), &claimed) == STATUS_IO_TIMEOUT && !claimed && !cpuReleases);
    resetModel(); noClock = 1;
    assert(MarcoGen3PrepareNic(bar(), sizeof(registers), &claimed) == STATUS_IO_TIMEOUT && !cpuReleases);
    resetModel(); registers[GpControl/4] = 0;
    assert(MarcoGen3PrepareNic(bar(), sizeof(registers), &claimed) == STATUS_DEVICE_POWERED_OFF);
    resetModel(); registers[HwRevision/4] = 0x371;
    assert(MarcoGen3PrepareNic(bar(), sizeof(registers), &claimed) == STATUS_DEVICE_CONFIGURATION_ERROR && !writeCount);
    resetModel(); assert(MarcoGen3PrepareNic(bar(), 64, &claimed) == STATUS_DEVICE_CONFIGURATION_ERROR && !writeCount);
    resetModel(); noMasterAck = 1; registers[GpControl/4] |= 1;
    assert(MarcoGen3Quiesce(bar(), sizeof(registers)) == STATUS_IO_TIMEOUT);
    resetModel(); registers[ResetReg/4] = UINT32_MAX;
    assert(MarcoGen3Quiesce(bar(), sizeof(registers)) == STATUS_DEVICE_NOT_CONNECTED);
    resetModel(); registers[HwRevision/4] = UINT32_MAX;
    assert(MarcoGen3Quiesce(bar(), sizeof(registers)) == STATUS_DEVICE_NOT_CONNECTED && !writeCount);
    resetModel(); registers[ResetReg/4] = 0xa5a5a5a1;
    assert(MarcoGen3Quiesce(bar(), sizeof(registers)) == STATUS_DEVICE_NOT_CONNECTED);
    resetModel(); exposed = FALSE; registers[HwRevision/4] = UINT32_MAX;
    assert(MarcoGen3Start(bar(), sizeof(registers), &boot, &exposed) == STATUS_DEVICE_NOT_CONNECTED &&
        !exposed && !cpuReleases && !writeCount);
}

static void verifyProductResetGate(void)
{
    static const ULONG blocked[] = {0x80, UINT32_MAX, 0xa5a5a5a0, 0x5a5a5a5e};
    static const ULONG expected[] = {0x24, 0x448, 0x24};
    MARCO_GEN3_BOOT boot = {{0x9000}, 0x44000, 0x430};
    unsigned i;
    for (i = 0; i < sizeof(blocked)/sizeof(blocked[0]); ++i) {
        BOOLEAN claimed = FALSE, exposed = FALSE;
        size_t begin;
        resetModel();
        assert(MarcoGen3PrepareNic(bar(), sizeof(registers), &claimed) == 0 && claimed);
        simulatedSbConfig = blocked[i];
        begin = writeCount;
        assert(MarcoGen3Start(bar(), sizeof(registers), &boot, &exposed) ==
            (i == 0 ? STATUS_DEVICE_BUSY : STATUS_DEVICE_NOT_CONNECTED));
        assert(sbReads == 1 && !exposed && !cpuReleases && !doorbells && !barrierCount);
        assert(!(registers[0x24/4] & 8));
        assert(writeCount - begin == sizeof(expected)/sizeof(expected[0]));
        assert(!memcmp(writes + begin, expected, sizeof(expected)));
    }
}

static void verifyWire(void)
{
    static uint8_t scratch[1660], context[104], commands[32768], sentinel[8];
    MarcoGen3Addresses addresses = {0x1000,0x2000,0x10000,0x3000,0x20000,0x40000,0x60000};
    MarcoAx101DramMap dram;
    const uint8_t step[] = {1,0xff,4,7,0x22,0x33};
    size_t i;
    memset(&dram, 0xb4, sizeof(dram));
    memset(context, 0x55, sizeof(context));
    assert(MarcoGen3Encode(&addresses, 0x430, step, &dram, scratch, context, commands, sentinel));
    assert(scratch[0]==0x30 && scratch[1]==4 && scratch[4]==0x9f && scratch[5]==1);
    assert(scratch[8]==2 && scratch[10]==0x0f && scratch[50]==2);
    assert(!memcmp(scratch+76,"\1\4\7\x22\x33\0\0\0",8));
    assert(!memcmp(scratch+124, dram.bytes, 1536));
    assert(context[9]==0x10 && context[18]==6 && context[25]==0x18 && context[33]==0x1c);
    assert(context[54]==1 && context[62]==4 && context[68]==4 && context[70]==12);
    assert(context[89]==0x20 && context[96]==0x7c && context[97]==6 && context[103]==0);
    assert(!memcmp(sentinel,"\x06\x0f\xff\xff\0\0\0\0",8));
    for (i=0; i<128; ++i) {
        const uint8_t *slot = commands+256*i;
        assert(slot[0]==1 && slot[2]==8 && slot[5]==0x30 && slot[255]==0);
    }
    assert(!MarcoGen3Encode(&addresses, 0x371, NULL, &dram, scratch, context, commands, sentinel));
    assert(!MarcoGen3Range(0xfffff000,4096) && !MarcoGen3Range(0x1001,8) && !MarcoGen3Range(0,1));
    assert(MarcoGen3Range64(UINT64_C(0x100000000), 4096) && MarcoGen3Range64(UINT64_C(0x345000000), 131072));
    assert(!MarcoGen3Range64(UINT64_C(0x1fffff000), 4096) && !MarcoGen3Range64(UINT64_C(1) << 52, 4096));
    {
        MarcoGen3Addresses high = {UINT64_C(0x200001000), UINT64_C(0x200002000), UINT64_C(0x200010000),
            UINT64_C(0x200003000), UINT64_C(0x200020000), UINT64_C(0x200040000), UINT64_C(0x200060000)};
        assert(!MarcoGen3Encode(&high, 0x430, step, &dram, scratch, context, commands, sentinel));
        assert(MarcoGen3Encode64(&high, 0x430, step, &dram, scratch, context, commands, sentinel));
        assert(context[12] == 2 && scratch[52] == 2);
    }
}
#include "pnvm_boot_checks.h"

int main(void)
{
    {
        ULONG deviceUs;
        ULONGLONG host;
        resetModel(); registers[0x24/4]|=1;
        assert(MarcoGen3SampleClock(bar(),sizeof(registers),&deviceUs,&host)==STATUS_SUCCESS &&
            deviceUs==0xfffffffeu && host>0 && !(registers[0x24/4]&8u));
        gp2Delay=7000;
        assert(MarcoGen3SampleClock(bar(),sizeof(registers),&deviceUs,&host)==STATUS_DEVICE_BUSY &&
            !(registers[0x24/4]&8u)); gp2Delay=0;
    }
    verifyColdClock(); verifyColdStopFailures();
    verifyWire(); verifyBoot(); verifyProductResetGate(); verifyOptionalPnvm();
    puts("AX101 Gen3 control blocks, fixed-register boot and DMA-stop model checks passed.");
    return 0;
}

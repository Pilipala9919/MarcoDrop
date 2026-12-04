/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include <stdint.h>
#include "readiness.h"

/* Fixed board-only CSR experiment. The adapter defines the named register
 * operations before including this file. There is no caller-selected address,
 * bit mask, value, or operation. An adapter must refuse MMIO after revocation.
 * Linux v6.12 iwlwifi: pcie/drv.c:1388-1408 (early probe), iwl-io.c:446-492
 * (D0 activation), pcie/trans-gen2.c:79-95 (power-down) and pcie/trans.c
 * (fast ownership, stop master, shared reset). No uCode or DMA is started. */
typedef struct {
    uint32_t Flags;
    uint32_t AttemptReason;
    uint32_t CleanupReason;
#ifdef MARCO_UMDF_RESET_DIAGNOSTICS
    uint32_t ResetEvidence;
#endif
} MARCO_COLD_RESULT;

enum {
    MarcoColdEligible = 1u << 0,     MarcoColdClaimIssued = 1u << 1,
    MarcoColdClaimObserved = 1u << 2, MarcoColdMboxIssued = 1u << 3,
    MarcoColdInitIssued = 1u << 4,   MarcoColdClockObserved = 1u << 5,
    MarcoColdStopIssued = 1u << 6,   MarcoColdStopped = 1u << 7,
    MarcoColdResetIssued = 1u << 8,  MarcoColdPostResetVerified = 1u << 9
};
enum {
    MarcoColdOk, MarcoColdProfileMismatch, MarcoColdBaselineMismatch,
    MarcoColdDeviceUnavailable, MarcoColdOwnershipTimeout, MarcoColdOwnershipLost,
    MarcoColdClockTimeout, MarcoColdMasterStopTimeout, MarcoColdResetUnconfirmed,
    MarcoColdControlsUnconfirmed, MarcoColdTimeUnavailable, MarcoColdUnexpectedControl
};
enum {
    MarcoColdNicReady = 0x00400000u, MarcoColdOsAlive = 0x20u,
    MarcoColdInit = 0x4u, MarcoColdAccess = 0x8u, MarcoColdClock = 0x1u,
    MarcoColdStop = 0x200u, MarcoColdDisabled = 0x100u, MarcoColdSwReset = 0x80u,
    MarcoColdNevoReset = 0x1u,
    /* FORCE_NMI and SW_RESET are active triggers; never replay NEVO_RESET in RMWs. */
    MarcoColdResetTriggers = 0x82u
};

typedef struct {
    uint64_t Start;
    uint64_t Last;
    unsigned Samples;
} MARCO_COLD_TIMER;

static inline int MarcoColdValid(uint32_t value)
{
    return value != UINT32_MAX && (value & 0xfffffff0u) != 0xa5a5a5a0u &&
           (value & 0xfffffff0u) != 0x5a5a5a50u;
}

static inline uint32_t MarcoColdStartTimer(void *ctx, MARCO_COLD_TIMER *timer)
{
    timer->Start = timer->Last = MarcoColdNowUs(ctx);
    timer->Samples = 0;
    return timer->Start == UINT64_MAX ? MarcoColdTimeUnavailable : MarcoColdOk;
}

/* A stopped or backwards test clock must not create an unbounded hardware loop. */
static inline uint32_t MarcoColdElapsed(void *ctx, MARCO_COLD_TIMER *timer, uint64_t *us)
{
    uint64_t now = MarcoColdNowUs(ctx);
    if (now == UINT64_MAX || now < timer->Last || ++timer->Samples > 250000u)
        return MarcoColdTimeUnavailable;
    timer->Last = now;
    *us = now - timer->Start;
    return MarcoColdOk;
}

static inline uint32_t MarcoColdReadOwner(void *ctx, int *owned)
{
    uint32_t hwIf;
    if (!MarcoColdPresent(ctx)) return MarcoColdDeviceUnavailable;
    hwIf = MarcoColdReadHwIf(ctx);
    if (!MarcoColdValid(hwIf)) return MarcoColdDeviceUnavailable;
    *owned = (hwIf & MarcoColdNicReady) != 0;
    return MarcoColdOk;
}

static inline uint32_t MarcoColdRequireOwner(void *ctx)
{
    int owned = 0;
    uint32_t reason = MarcoColdReadOwner(ctx, &owned);
    if (reason) return reason;
    return owned ? MarcoColdOk : MarcoColdOwnershipLost;
}

/* The first read flushes the posted claim. These deadlines bound retries,
 * not the time of a silicon transition: Windows can deschedule the thread
 * between issuing a write and reading its acknowledgement. Check the actual
 * sample before deciding whether to request another, as iwl_poll_bit does. */
static inline uint32_t MarcoColdObserveClaim(void *ctx, MARCO_COLD_TIMER *timer,
                                            MARCO_COLD_RESULT *result)
{
    uint64_t elapsed;
    for (;;) {
        int owned = 0;
        uint32_t reason = MarcoColdReadOwner(ctx, &owned);
        if (reason) return reason;
        if (owned) result->Flags |= MarcoColdClaimObserved;
        reason = MarcoColdElapsed(ctx, timer, &elapsed);
        if (reason) return reason;
        if (owned) return MarcoColdOk;
        if (elapsed >= 50u) return MarcoColdOwnershipTimeout;
        MarcoColdPause(ctx);
    }
}

static inline uint32_t MarcoColdStartClock(void *ctx, MARCO_COLD_RESULT *result)
{
    MARCO_COLD_TIMER timer;
    uint64_t elapsed;
    uint32_t gp, mbox, flags, reason = MarcoColdRequireOwner(ctx);
    if (reason) return reason;
    mbox = MarcoColdReadMbox(ctx);
    if (!MarcoColdValid(mbox)) return MarcoColdDeviceUnavailable;
    reason = MarcoColdRequireOwner(ctx);
    if (reason) return reason;
    if (!MarcoColdWriteMbox(ctx, mbox | MarcoColdOsAlive)) return MarcoColdDeviceUnavailable;
    result->Flags |= MarcoColdMboxIssued;
    gp = MarcoColdReadGp(ctx);
    if (!MarcoDecodePassiveReadiness(gp, 0, &flags)) return MarcoColdDeviceUnavailable;
    if (flags != 4u) return MarcoColdUnexpectedControl;
    reason = MarcoColdRequireOwner(ctx);
    if (reason) return reason;
    reason = MarcoColdStartTimer(ctx, &timer);
    if (reason) return reason;
    if (!MarcoColdWriteGp(ctx, gp | MarcoColdInit)) return MarcoColdDeviceUnavailable;
    result->Flags |= MarcoColdInitIssued;
    for (;;) {
        reason = MarcoColdRequireOwner(ctx);
        if (reason) return reason;
        gp = MarcoColdReadGp(ctx);
        if (!MarcoColdValid(gp)) return MarcoColdDeviceUnavailable;
        if (!(gp & MarcoColdInit) || (gp & MarcoColdAccess)) return MarcoColdUnexpectedControl;
        reason = MarcoColdElapsed(ctx, &timer, &elapsed);
        if (reason) return reason;
        if (gp & MarcoColdClock) {
            result->Flags |= MarcoColdClockObserved;
            return MarcoColdOk;
        }
        if (elapsed >= 25000u) return MarcoColdClockTimeout;
        MarcoColdPause(ctx);
    }
}

static inline uint32_t MarcoColdStopMaster(void *ctx, MARCO_COLD_RESULT *result)
{
    uint32_t reset, reason = MarcoColdRequireOwner(ctx);
    MARCO_COLD_TIMER timer;
    uint64_t elapsed;
    if (reason) return reason;
    reset = MarcoColdReadReset(ctx);
    if (!MarcoColdValid(reset)) return MarcoColdDeviceUnavailable;
    if (reset & (MarcoColdStop | MarcoColdDisabled | MarcoColdResetTriggers))
        return MarcoColdUnexpectedControl;
    reason = MarcoColdRequireOwner(ctx);
    if (reason) return reason;
    reason = MarcoColdStartTimer(ctx, &timer);
    if (reason) return reason;
    if (!MarcoColdWriteReset(ctx, (reset & ~MarcoColdNevoReset) | MarcoColdStop)) return MarcoColdDeviceUnavailable;
    result->Flags |= MarcoColdStopIssued;
    for (;;) {
        reason = MarcoColdRequireOwner(ctx);
        if (reason) return reason;
        reset = MarcoColdReadReset(ctx);
        if (!MarcoColdValid(reset)) return MarcoColdDeviceUnavailable;
        if (reset & MarcoColdResetTriggers) return MarcoColdUnexpectedControl;
        reason = MarcoColdElapsed(ctx, &timer, &elapsed);
        if (reason) return reason;
        if (reset & MarcoColdDisabled) {
            result->Flags |= MarcoColdStopped;
            return MarcoColdOk;
        }
        if (elapsed >= 100u) return MarcoColdMasterStopTimeout;
        MarcoColdPause(ctx);
    }
}

static inline uint32_t MarcoColdResetAndCheck(void *ctx, MARCO_COLD_RESULT *result)
{
    MARCO_COLD_TIMER timer;
    uint64_t elapsed;
    uint32_t gp, reset, reason = MarcoColdRequireOwner(ctx);
    int owned;
    if (reason) return reason;
    reset = MarcoColdReadReset(ctx);
    if (!MarcoColdValid(reset)) return MarcoColdDeviceUnavailable;
    if ((reset & MarcoColdResetTriggers) || !(reset & MarcoColdDisabled))
        return MarcoColdResetUnconfirmed;
    reason = MarcoColdRequireOwner(ctx);
    if (reason) return reason;
    if (!MarcoColdWriteReset(ctx, (reset & ~MarcoColdNevoReset) | MarcoColdSwReset)) return MarcoColdDeviceUnavailable;
    result->Flags |= MarcoColdResetIssued;
    /* The silicon delay starts after the command. Do not touch MMIO while
     * the shared controller is resetting. An OS scheduling delay is benign. */
    reason = MarcoColdStartTimer(ctx, &timer);
    if (reason) return reason;
    do {
        if (!MarcoColdPresent(ctx)) return MarcoColdDeviceUnavailable;
        reason = MarcoColdElapsed(ctx, &timer, &elapsed);
        if (reason) return reason;
        if (elapsed < 5000u) MarcoColdPause(ctx);
    } while (elapsed < 5000u);
    reset = MarcoColdReadReset(ctx);
    if (!MarcoColdValid(reset)) return MarcoColdDeviceUnavailable;
    /* STOP_MASTER is our command. A reset that left it outstanding has
     * not restored that control. MASTER_DISABLED alone is device status. */
    if (reset & (MarcoColdResetTriggers | MarcoColdStop)) return MarcoColdResetUnconfirmed;
    reason = MarcoColdReadOwner(ctx, &owned);
    if (reason) return reason;
    gp = MarcoColdReadGp(ctx);
    if (!MarcoColdValid(gp)) return MarcoColdDeviceUnavailable;
    if (gp & MarcoColdAccess) return MarcoColdControlsUnconfirmed;
    if (gp & MarcoColdInit) {
        /* Reset can legitimately release the semaphore. Never reclaim it or
         * write INIT_DONE across someone else's ownership just to clean up. */
        if (!owned) return MarcoColdControlsUnconfirmed;
        reason = MarcoColdRequireOwner(ctx);
        if (reason) return reason;
        if (!MarcoColdWriteGp(ctx, gp & ~(uint32_t)MarcoColdInit)) return MarcoColdDeviceUnavailable;
        gp = MarcoColdReadGp(ctx);
        if (!MarcoColdValid(gp)) return MarcoColdDeviceUnavailable;
        if (gp & (MarcoColdInit | MarcoColdAccess)) return MarcoColdControlsUnconfirmed;
    }
    result->Flags |= MarcoColdPostResetVerified;
    return MarcoColdOk;
}

static inline MARCO_COLD_RESULT MarcoRunColdClock(void *ctx, uint32_t revision, uint32_t radio)
{
    MARCO_COLD_RESULT result = {0, 0, 0};
    MARCO_COLD_TIMER timer;
    uint32_t gp, hwIf, reset, flags;
    if (revision != 0x430u || radio != 0x0010c000u) {
        result.AttemptReason = MarcoColdProfileMismatch;
        return result;
    }
    if (!MarcoColdPresent(ctx)) {
        result.AttemptReason = MarcoColdDeviceUnavailable;
        return result;
    }
    gp = MarcoColdReadGp(ctx);
    if (!MarcoColdValid(gp)) {
        result.AttemptReason = MarcoColdDeviceUnavailable;
        return result;
    }
    reset = MarcoColdReadReset(ctx);
    if (!MarcoColdValid(reset)) {
        result.AttemptReason = MarcoColdDeviceUnavailable;
        return result;
    }
#ifdef MARCO_UMDF_RESET_DIAGNOSTICS
    /* Report only the five baseline reset bits that govern the existing gate.
     * The validity bit distinguishes a valid all-clear sample from no sample. */
    result.ResetEvidence = (1u << 5) |
        ((reset & MarcoColdStop) ? 1u : 0u) |
        ((reset & MarcoColdDisabled) ? 2u : 0u) |
        ((reset & MarcoColdSwReset) ? 4u : 0u) |
        ((reset & 2u) ? 8u : 0u) |   /* FORCE_NMI */
        ((reset & 1u) ? 16u : 0u);   /* NEVO_RESET */
#endif
    hwIf = MarcoColdReadHwIf(ctx);
    if (!MarcoDecodePassiveReadiness(gp, hwIf, &flags)) {
        result.AttemptReason = MarcoColdDeviceUnavailable;
        return result;
    }
    if (flags != 4u) {
        result.AttemptReason = MarcoColdBaselineMismatch;
        return result;
    }
    /* Start only with unambiguous reset controls and stop acknowledgement:
     * a pre-existing MASTER_DISABLED would not establish a fresh stop ACK. */
    if (reset & (MarcoColdStop | MarcoColdDisabled | MarcoColdResetTriggers)) {
        result.AttemptReason = MarcoColdUnexpectedControl;
        return result;
    }
    result.Flags |= MarcoColdEligible;
    result.AttemptReason = MarcoColdStartTimer(ctx, &timer);
    if (result.AttemptReason) return result;
    if (!MarcoColdWriteHwIf(ctx, hwIf | MarcoColdNicReady)) {
        result.AttemptReason = MarcoColdDeviceUnavailable;
        return result;
    }
    result.Flags |= MarcoColdClaimIssued;
    result.AttemptReason = MarcoColdObserveClaim(ctx, &timer, &result);
    if (!result.AttemptReason) result.AttemptReason = MarcoColdStartClock(ctx, &result);
    if (!(result.Flags & MarcoColdClaimObserved) ||
        result.AttemptReason == MarcoColdDeviceUnavailable ||
        result.AttemptReason == MarcoColdOwnershipLost ||
        result.AttemptReason == MarcoColdUnexpectedControl)
        return result;
    result.CleanupReason = MarcoColdStopMaster(ctx, &result);
    /* The diagnostic has no queues of its own. Be stricter than upstream's
     * full-driver stop path: issue a shared reset only after positive stop ACK. */
    if (!result.CleanupReason) result.CleanupReason = MarcoColdResetAndCheck(ctx, &result);
    return result;
}

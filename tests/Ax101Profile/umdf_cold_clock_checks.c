/* SPDX-License-Identifier: GPL-3.0-only */
#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

enum behavior {
    NORMAL, NO_CLAIM, LATE_CLAIM, LOSE_BEFORE_MBOX, LOST_WHILE_CLOCKING,
    NEVER_CLOCK, NEVER_STOP, LATE_STOP, RESET_STUCK, RELEASE_INIT_SET,
    RETAIN_INIT_SET, IGNORE_CLEAR, REMOVE_DURING_SETTLE, SENTINEL_CLOCK,
    ACCESS_INTERFERENCE, MBOX_GONE, BROKEN_CLOCK, RESET_INVALID_AFTER_STOP,
    STOP_PERSISTS_AFTER_RESET, IDLE_DISABLED_AFTER_RESET
};
typedef struct {
    enum behavior mode;
    uint32_t hwIf, gp, reset, mbox;
    uint64_t now, resetAt;
    int granted, removed, prohibitWrites, initialized, resetIssued;
    unsigned writes, ownerReads, clears, reads;
    char sequence[16];
} DEVICE;

static DEVICE device(enum behavior mode)
{
    DEVICE d = {0};
    d.mode = mode;
    d.hwIf = 2u;            /* unrelated bits survive all RMWs */
    d.gp = 0x08000100u;     /* hardware radio switch allows operation */
    d.mbox = 4u;
    return d;
}

static int MarcoColdPresent(void *ctx) { return !((DEVICE *)ctx)->removed; }
static uint64_t MarcoColdNowUs(void *ctx)
{
    DEVICE *d = ctx;
    return d->mode == BROKEN_CLOCK ? UINT64_MAX : d->now;
}
static void MarcoColdPause(void *ctx)
{
    DEVICE *d = ctx;
    d->now += 10;
    if (d->mode == REMOVE_DURING_SETTLE && d->resetIssued) {
        d->removed = d->prohibitWrites = 1;
    }
}
static void mark(DEVICE *d, char name)
{
    assert(!d->removed && !d->prohibitWrites && d->writes + 1 < sizeof(d->sequence));
    d->sequence[d->writes++] = name;
    d->sequence[d->writes] = 0;
}
static void touch(DEVICE *d)
{
    assert(!d->removed);
    if (d->resetIssued) assert(d->now >= d->resetAt + 5000u);
    ++d->reads;
}

static uint32_t MarcoColdReadHwIf(void *ctx)
{
    DEVICE *d = ctx;
    touch(d);
    if (d->granted) {
        if ((d->mode == LOSE_BEFORE_MBOX && ++d->ownerReads == 3) ||
            (d->mode == LOST_WHILE_CLOCKING && d->initialized)) {
            d->hwIf &= ~0x00400000u;
            d->granted = 0;
            d->prohibitWrites = 1;
        }
    }
    return d->hwIf;
}
static int MarcoColdWriteHwIf(void *ctx, uint32_t value)
{
    DEVICE *d = ctx;
    mark(d, 'C');
    assert(value == (d->hwIf | 0x00400000u));
    if (d->mode == LATE_CLAIM) d->now += 51;
    if (d->mode != NO_CLAIM) {
        d->granted = 1;
        d->hwIf = value;
    }
    return 1;
}
static uint32_t MarcoColdReadMbox(void *ctx)
{
    DEVICE *d = ctx;
    touch(d);
    return d->mbox;
}
static int MarcoColdWriteMbox(void *ctx, uint32_t value)
{
    DEVICE *d = ctx;
    if (d->mode == MBOX_GONE) {
        d->removed = d->prohibitWrites = 1;
        return 0;
    }
    mark(d, 'M');
    assert(d->granted && value == (d->mbox | 0x20u));
    d->mbox = value;
    return 1;
}
static uint32_t MarcoColdReadGp(void *ctx)
{
    DEVICE *d = ctx;
    touch(d);
    if (d->initialized && d->mode == SENTINEL_CLOCK) {
        d->prohibitWrites = 1;
        return 0x5a5a5a5au;
    }
    if (d->initialized && d->mode == ACCESS_INTERFERENCE) {
        d->prohibitWrites = 1;
        return d->gp | 8u;
    }
    return d->gp;
}
static int MarcoColdWriteGp(void *ctx, uint32_t value)
{
    DEVICE *d = ctx;
    assert(d->granted);
    if (value & 4u) {
        mark(d, 'I');
        assert(value == (d->gp | 4u));
        d->gp = value | (d->mode == NEVER_CLOCK ? 0u : 1u);
        d->initialized = 1;
    } else {
        mark(d, 'G');
        assert(d->resetIssued && value == (d->gp & ~4u));
        ++d->clears;
        if (d->mode != IGNORE_CLEAR) d->gp = value;
    }
    return 1;
}
static uint32_t MarcoColdReadReset(void *ctx)
{
    DEVICE *d = ctx;
    touch(d);
    if (d->mode == RESET_INVALID_AFTER_STOP && (d->reset & 0x200u)) {
        d->prohibitWrites = 1;
        return 0xa5a5a5a0u;
    }
    return d->reset;
}
static int MarcoColdWriteReset(void *ctx, uint32_t value)
{
    DEVICE *d = ctx;
    assert(d->granted);
    if (value & 0x80u) {
        mark(d, 'R');
        assert((d->reset & 0x100u) && value == ((d->reset & ~1u) | 0x80u));
        d->resetIssued = 1;
        d->resetAt = d->now;
        d->reset = 0;
        if (d->mode == RESET_STUCK) d->reset = 0x80u;
        if (d->mode == STOP_PERSISTS_AFTER_RESET) d->reset = 0x200u;
        if (d->mode == IDLE_DISABLED_AFTER_RESET) d->reset = 0x101u;
        d->gp &= ~1u;
        if (d->mode != RETAIN_INIT_SET && d->mode != IGNORE_CLEAR) {
            d->granted = 0;
            d->hwIf &= ~0x00400000u;
            d->prohibitWrites = 1;
            if (d->mode != RELEASE_INIT_SET) d->gp &= ~4u;
        }
    } else {
        mark(d, 'S');
        assert(value == ((d->reset & ~1u) | 0x200u));
        d->reset = value | (d->mode == NEVER_STOP ? 0u : 0x100u);
        if (d->mode == LATE_STOP) d->now += 101;
    }
    return 1;
}

#include "../../drivers/ax101-umdf/cold_clock.h"

#ifdef MARCO_UMDF_RESET_DIAGNOSTICS
_Static_assert(sizeof(MARCO_COLD_RESULT) == 16 && offsetof(MARCO_COLD_RESULT, ResetEvidence) == 12,
               "v6 reset evidence follows the v5 record");
static void initial_reset_evidence(void)
{
    static const struct { uint32_t raw, expected, reason; } samples[] = {
        {0x200u, 0x21u, MarcoColdUnexpectedControl},
        {0x100u, 0x22u, MarcoColdUnexpectedControl},
        {0x080u, 0x24u, MarcoColdUnexpectedControl},
        {0x002u, 0x28u, MarcoColdUnexpectedControl},
        {0x001u, 0x30u, MarcoColdOk},
        {0x80000383u, 0x3fu, MarcoColdUnexpectedControl},
        {0xa5a5a5afu, 0u, MarcoColdDeviceUnavailable},
        {0u, 0x20u, MarcoColdOk},
        {0x4000u, 0x20u, MarcoColdOk}
    };
    unsigned i;
    for (i = 0; i < sizeof(samples) / sizeof(samples[0]); ++i) {
        DEVICE d = device(NORMAL);
        MARCO_COLD_RESULT r;
        d.reset = samples[i].raw;
        r = MarcoRunColdClock(&d, 0x430u, 0x0010c000u);
        assert(r.ResetEvidence == samples[i].expected && r.AttemptReason == samples[i].reason);
        if (r.AttemptReason) {
            assert(!d.writes && !r.Flags);
            assert(d.reads == (r.AttemptReason == MarcoColdDeviceUnavailable ? 2u : 3u));
        } else {
            assert(r.Flags == 0x3ffu && r.CleanupReason == MarcoColdOk && strcmp(d.sequence, "CMISR") == 0);
        }
    }
}
#else
_Static_assert(sizeof(MARCO_COLD_RESULT) == 12, "v5 result remains three DWORDs");
#endif

static void scenario(enum behavior mode, unsigned int attempt, unsigned int cleanup,
                     unsigned int flags, const char *sequence)
{
    DEVICE d = device(mode);
    MARCO_COLD_RESULT r = MarcoRunColdClock(&d, 0x430u, 0x0010c000u);
    assert(r.AttemptReason == attempt && r.CleanupReason == cleanup && r.Flags == flags);
    assert(strcmp(d.sequence, sequence) == 0);
}

int main(void)
{
    static const uint32_t rejectedGp[] = {0u, 0x08000001u, 0x08000004u,
                                         0x08000008u, 0x08000010u};
    static const uint32_t rejectedReset[] = {2u, 0x80u, 0x100u, 0x200u};
    unsigned int i;
    DEVICE d = device(NORMAL);
    MARCO_COLD_RESULT r;
#ifdef MARCO_UMDF_RESET_DIAGNOSTICS
    initial_reset_evidence();
#endif
    r = MarcoRunColdClock(&d, 0x431, 0x0010c000u);
    assert(r.AttemptReason == MarcoColdProfileMismatch && !r.Flags && !d.reads && !d.writes);
    r = MarcoRunColdClock(&d, 0x430, 0x0010c001u);
    assert(r.AttemptReason == MarcoColdProfileMismatch && !d.reads && !d.writes);
    for (i = 0; i < sizeof(rejectedGp) / sizeof(rejectedGp[0]); ++i) {
        d = device(NORMAL);
        d.gp = rejectedGp[i];
        r = MarcoRunColdClock(&d, 0x430, 0x0010c000u);
        assert(r.AttemptReason == MarcoColdBaselineMismatch && !r.Flags && !d.writes);
    }
    for (i = 0; i < sizeof(rejectedReset) / sizeof(rejectedReset[0]); ++i) {
        d = device(NORMAL);
        d.reset = rejectedReset[i];
        r = MarcoRunColdClock(&d, 0x430, 0x0010c000u);
        assert(r.AttemptReason == MarcoColdUnexpectedControl && !r.Flags && !d.writes);
    }
    d = device(NORMAL);
    d.hwIf |= 0x00400000u;
    r = MarcoRunColdClock(&d, 0x430, 0x0010c000u);
    assert(r.AttemptReason == MarcoColdBaselineMismatch && !r.Flags && !d.writes);
    d = device(NORMAL);
    d.reset = UINT32_MAX;
    r = MarcoRunColdClock(&d, 0x430, 0x0010c000u);
    assert(r.AttemptReason == MarcoColdDeviceUnavailable && !r.Flags && !d.writes);
    d = device(NORMAL);
    d.removed = 1;
    r = MarcoRunColdClock(&d, 0x430, 0x0010c000u);
    assert(r.AttemptReason == MarcoColdDeviceUnavailable && !d.reads && !d.writes);
    scenario(NORMAL, 0, 0, 0x3ff, "CMISR");
    scenario(RETAIN_INIT_SET, 0, 0, 0x3ff, "CMISRG");
    scenario(RELEASE_INIT_SET, 0, MarcoColdControlsUnconfirmed, 0x1ff, "CMISR");
    scenario(IGNORE_CLEAR, 0, MarcoColdControlsUnconfirmed, 0x1ff, "CMISRG");
    scenario(NO_CLAIM, MarcoColdOwnershipTimeout, 0, 0x3, "C");
    scenario(LATE_CLAIM, 0, 0, 0x3ff, "CMISR");
    scenario(LOSE_BEFORE_MBOX, MarcoColdOwnershipLost, 0, 0x7, "C");
    scenario(LOST_WHILE_CLOCKING, MarcoColdOwnershipLost, 0, 0x1f, "CMI");
    scenario(NEVER_CLOCK, MarcoColdClockTimeout, 0, 0x3df, "CMISR");
    scenario(NEVER_STOP, 0, MarcoColdMasterStopTimeout, 0x7f, "CMIS");
    scenario(LATE_STOP, 0, 0, 0x3ff, "CMISR");
    scenario(RESET_STUCK, 0, MarcoColdResetUnconfirmed, 0x1ff, "CMISR");
    scenario(REMOVE_DURING_SETTLE, 0, MarcoColdDeviceUnavailable, 0x1ff, "CMISR");
    scenario(SENTINEL_CLOCK, MarcoColdDeviceUnavailable, 0, 0x1f, "CMI");
    scenario(ACCESS_INTERFERENCE, MarcoColdUnexpectedControl, 0, 0x1f, "CMI");
    scenario(MBOX_GONE, MarcoColdDeviceUnavailable, 0, 0x7, "C");
    scenario(BROKEN_CLOCK, MarcoColdTimeUnavailable, 0, 1, "");
    scenario(RESET_INVALID_AFTER_STOP, 0, MarcoColdDeviceUnavailable, 0x7f, "CMIS");
    scenario(STOP_PERSISTS_AFTER_RESET, 0, MarcoColdResetUnconfirmed, 0x1ff, "CMISR");
    scenario(IDLE_DISABLED_AFTER_RESET, 0, 0, 0x3ff, "CMISR");
    return 0;
}

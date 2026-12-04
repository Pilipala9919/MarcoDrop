/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef MARCODROP_UMDF_ALIVE_BOOT_H
#define MARCODROP_UMDF_ALIVE_BOOT_H

#include "../ax101/irq_format.h"
#include "../ax101/ax101_address.h"
#include "awe_staging.h"

enum {
    MarcoUmdfBootWindowBytes = 0x3000u,
    MarcoUmdfCsrHwIf = 0x00u,
    MarcoUmdfCsrInterruptTimer = 0x04u,
    MarcoUmdfCsrInterruptCauses = 0x08u,
    MarcoUmdfCsrReset = 0x20u,
    MarcoUmdfCsrGpControl = 0x24u,
    MarcoUmdfCsrHwRev = 0x28u,
    MarcoUmdfCsrGio = 0x3cu,
    MarcoUmdfCsrGp1Clear = 0x5cu,
    MarcoUmdfCsrMailboxSet = 0x88u,
    MarcoUmdfCsrRfId = 0x9cu,
    MarcoUmdfCsrShadowControl = 0xa8u,
    MarcoUmdfCsrLastLtr = 0xdcu,
    MarcoUmdfCsrChickenBits = 0x100u,
    MarcoUmdfCsrContextAddr = 0x118u,
    MarcoUmdfCsrImlAddr = 0x120u,
    MarcoUmdfCsrImlSize = 0x128u,
    MarcoUmdfCsrHpetDebug = 0x240u,
    MarcoUmdfCsrPeriphWriteAddr = 0x444u,
    MarcoUmdfCsrPeriphReadAddr = 0x448u,
    MarcoUmdfCsrPeriphWriteData = 0x44cu,
    MarcoUmdfCsrPeriphReadData = 0x450u,
    MarcoUmdfCsrTxDoorbell = 0x460u,
    MarcoUmdfCsrRxDoorbell = 0x1c80u,
    MarcoUmdfCsrFlowCauses = 0x2800u,
    MarcoUmdfCsrFlowMask = 0x2804u,
    MarcoUmdfCsrHwCauses = 0x2808u,
    MarcoUmdfCsrHwMask = 0x280cu,
    MarcoUmdfCsrVectorAutoMask = 0x2810u,
    MarcoUmdfCsrQueueRoutes = 0x2880u,
    MarcoUmdfCsrOtherRoutes = 0x2890u
};

enum {
    MarcoUmdfPrphGp2Timer = 0x03d02c68u,
    MarcoUmdfPrphSbModifyCfgFlag = 0x03d03088u,
    MarcoUmdfSbCfgResidesInRom = 0x80u,
    MarcoUmdfPrphMsiMode = 0x03d05c00u,
    MarcoUmdfPrphIsr6Doorbell = 0x03d05c04u,
    MarcoUmdfPrphCpuRun = 0x03d05c44u,
    MarcoUmdfPrphRxStatus = 0x03d07824u,
    MarcoUmdfPrphRxConfig = 0x03d07880u
};

typedef enum {
    MarcoUmdfAliveRemappingActive = 1,
    MarcoUmdfAliveInterruptsNotReady = 2,
    MarcoUmdfAliveAweStagingFailed = 3,
    MarcoUmdfAlivePrepareNicFailed = 4,
    MarcoUmdfAliveStartFailed = 5,
    MarcoUmdfAliveWaitFailed = 6,
    MarcoUmdfAliveStopUnconfirmed = 7,
    MarcoUmdfAliveSucceeded = 8
} MarcoUmdfAliveStage;

typedef struct {
    int (*present)(void *io);
    uint32_t (*read32)(void *io, uint32_t offset);
    int (*write32)(void *io, uint32_t offset, uint32_t value);
    int (*write8)(void *io, uint32_t offset, uint8_t value);
    uint64_t (*nowUs)(void *io);
    void (*sleepUs)(void *io, uint32_t us);
    void (*memoryBarrier)(void *io);
    int (*armIrqs)(void *io);
    void (*disarmIrqs)(void *io);
    void (*rearmIrqs)(void *io);
    uint32_t (*waitIrqs)(void *io, uint32_t maxWaitUs);
} MarcoUmdfBootIoOps;

typedef struct {
    MarcoUmdfAliveStage stage;
    int32_t ntStatus;
    MarcoAx101AliveInfo alive;
    uint8_t aliveDelivered;
    uint8_t buffersReleased;
} MarcoUmdfAliveOutcome;

#ifndef MARCO_NT_STATUS_CODES_DEFINED
#define MARCO_NT_STATUS_CODES_DEFINED
#define MARCO_STATUS_SUCCESS ((int32_t)0)
#define MARCO_STATUS_UNSUCCESSFUL ((int32_t)0xc0000001u)
#define MARCO_STATUS_INVALID_PARAMETER ((int32_t)0xc000000du)
#define MARCO_STATUS_INSUFFICIENT_RESOURCES ((int32_t)0xc000009au)
#define MARCO_STATUS_DEVICE_BUSY ((int32_t)0xc00000aau)
#define MARCO_STATUS_IO_TIMEOUT ((int32_t)0xc00000b5u)
#define MARCO_STATUS_NOT_SUPPORTED ((int32_t)0xc00000bbu)
#define MARCO_STATUS_DEVICE_NOT_READY ((int32_t)0xc00000a3u)
#define MARCO_STATUS_DEVICE_CONFIGURATION_ERROR ((int32_t)0xc0000182u)
#define MARCO_STATUS_DEVICE_PROTOCOL_ERROR ((int32_t)0xc0000186u)
#define MARCO_STATUS_DEVICE_NOT_CONNECTED ((int32_t)0xc000009du)
#define MARCO_STATUS_DEVICE_POWERED_OFF ((int32_t)0xc0000265u)
#define MARCO_STATUS_DEVICE_HARDWARE_ERROR ((int32_t)0xc0000284u)
#define MARCO_STATUS_DEVICE_HUNG ((int32_t)0xc0000463u)
#endif

static inline int MarcoUmdfCsrBad(uint32_t v)
{
    return v == UINT32_MAX || (v & 0xfffffff0u) == 0xa5a5a5a0u || (v & 0xfffffff0u) == 0x5a5a5a50u;
}

static inline int32_t MarcoUmdfUpdateCsr(void *io, const MarcoUmdfBootIoOps *ops,
    uint32_t offset, uint32_t set, uint32_t clear)
{
    uint32_t cur;
    if (!ops->present(io)) return MARCO_STATUS_DEVICE_NOT_CONNECTED;
    cur = ops->read32(io, offset);
    if (MarcoUmdfCsrBad(cur)) return MARCO_STATUS_DEVICE_NOT_CONNECTED;
    return ops->write32(io, offset, (cur & ~clear) | set) ?
        MARCO_STATUS_SUCCESS : MARCO_STATUS_DEVICE_NOT_CONNECTED;
}

static inline int32_t MarcoUmdfPollCsr(void *io, const MarcoUmdfBootIoOps *ops,
    uint32_t offset, uint32_t mask, uint32_t want, uint32_t maxUs)
{
    uint64_t start = ops->nowUs(io);
    if (start == UINT64_MAX) return MARCO_STATUS_UNSUCCESSFUL;
    for (;;) {
        uint32_t cur;
        uint64_t now;
        if (!ops->present(io)) return MARCO_STATUS_DEVICE_NOT_CONNECTED;
        cur = ops->read32(io, offset);
        if (MarcoUmdfCsrBad(cur)) return MARCO_STATUS_DEVICE_NOT_CONNECTED;
        if ((cur & mask) == want) return MARCO_STATUS_SUCCESS;
        now = ops->nowUs(io);
        if (now == UINT64_MAX || now < start) return MARCO_STATUS_UNSUCCESSFUL;
        if (now - start >= maxUs) return MARCO_STATUS_IO_TIMEOUT;
        ops->sleepUs(io, maxUs > 1000u ? 250u : 5u);
    }
}

static inline int32_t MarcoUmdfRequestReset(void *io, const MarcoUmdfBootIoOps *ops, uint32_t bit)
{
    uint32_t reset = ops->read32(io, MarcoUmdfCsrReset);
    if (MarcoUmdfCsrBad(reset)) return MARCO_STATUS_DEVICE_NOT_CONNECTED;
    /* Preserve NEVO_RESET compatibility: reject only active FORCE_NMI/SW_RESET,
     * and clear bit 0 when writing CSR_RESET. */
    if (reset & 0x82u) return MARCO_STATUS_DEVICE_BUSY;
    return ops->write32(io, MarcoUmdfCsrReset, (reset & ~1u) | bit) ?
        MARCO_STATUS_SUCCESS : MARCO_STATUS_DEVICE_NOT_CONNECTED;
}

static inline int32_t MarcoUmdfClaimNic(void *io, const MarcoUmdfBootIoOps *ops, int *claimed)
{
    int32_t status = MarcoUmdfUpdateCsr(io, ops, MarcoUmdfCsrHwIf, 0x400000u, 0u);
    if (status == 0) status = MarcoUmdfPollCsr(io, ops, MarcoUmdfCsrHwIf, 0x400000u, 0x400000u, 1000u);
    if (status != 0) return status;
    *claimed = 1;
    return MarcoUmdfUpdateCsr(io, ops, MarcoUmdfCsrMailboxSet, 1u << 5, 0u);
}

static inline int32_t MarcoUmdfGrabMac(void *io, const MarcoUmdfBootIoOps *ops)
{
    int32_t status = MarcoUmdfUpdateCsr(io, ops, MarcoUmdfCsrGpControl, 8u, 0u);
    if (status != 0) return status;
    ops->sleepUs(io, 2u);
    status = MarcoUmdfPollCsr(io, ops, MarcoUmdfCsrGpControl, 0x11u, 1u, 15000u);
    if (status != 0) (void)MarcoUmdfUpdateCsr(io, ops, MarcoUmdfCsrGpControl, 0u, 8u);
    return status;
}

static inline int32_t MarcoUmdfPrepareNic(void *io, const MarcoUmdfBootIoOps *ops, int *claimed)
{
    uint32_t rev, rf, gp;
    int32_t status;
    *claimed = 0;
    if (!ops->present(io)) return MARCO_STATUS_DEVICE_NOT_CONNECTED;
    rev = ops->read32(io, MarcoUmdfCsrHwRev);
    rf = ops->read32(io, MarcoUmdfCsrRfId);
    if (MarcoUmdfCsrBad(rev) || MarcoUmdfCsrBad(rf)) return MARCO_STATUS_DEVICE_NOT_CONNECTED;
    if (rev != 0x430u || rf != 0x0010c000u) return MARCO_STATUS_DEVICE_CONFIGURATION_ERROR;

    status = MarcoUmdfClaimNic(io, ops, claimed);
    if (status != 0) return status;
    status = MarcoUmdfRequestReset(io, ops, 0x80u);
    if (status != 0) return status;
    ops->sleepUs(io, 6000u);
    *claimed = 0;
    status = MarcoUmdfClaimNic(io, ops, claimed);
    if (status != 0) return status;

    status = MarcoUmdfUpdateCsr(io, ops, MarcoUmdfCsrChickenBits, 0x00800000u, 0u);
    if (status == 0) status = MarcoUmdfUpdateCsr(io, ops, MarcoUmdfCsrHpetDebug, 0xffff0000u, 0u);
    if (status == 0) status = MarcoUmdfUpdateCsr(io, ops, MarcoUmdfCsrHwIf, 0x00080000u, 0u);
    if (status == 0) status = MarcoUmdfUpdateCsr(io, ops, MarcoUmdfCsrGio, 2u, 0u);
    if (status == 0) status = MarcoUmdfUpdateCsr(io, ops, MarcoUmdfCsrGpControl, 4u, 0u);
    if (status == 0) status = MarcoUmdfPollCsr(io, ops, MarcoUmdfCsrGpControl, 1u, 1u, 25000u);
    if (status != 0) return status;

    gp = ops->read32(io, MarcoUmdfCsrGpControl);
    if (MarcoUmdfCsrBad(gp)) return MARCO_STATUS_DEVICE_NOT_CONNECTED;
    if (!(gp & 0x08000000u)) return MARCO_STATUS_DEVICE_POWERED_OFF;
    if (!ops->write32(io, MarcoUmdfCsrGp1Clear, 2u) ||
        !ops->write32(io, MarcoUmdfCsrGp1Clear, 4u) ||
        !ops->write32(io, MarcoUmdfCsrInterruptCauses, UINT32_MAX) ||
        !ops->write8(io, MarcoUmdfCsrInterruptTimer, 0x40u))
        return MARCO_STATUS_DEVICE_NOT_CONNECTED;
    status = MarcoUmdfUpdateCsr(io, ops, MarcoUmdfCsrShadowControl, 0x800fffffu, 0u);
    if (status == 0) status = MarcoUmdfGrabMac(io, ops);
    if (status != 0) return status;
    if (!ops->write32(io, MarcoUmdfCsrPeriphWriteAddr, MarcoUmdfPrphMsiMode) ||
        !ops->write32(io, MarcoUmdfCsrPeriphWriteData, 1u << 25)) {
        (void)MarcoUmdfUpdateCsr(io, ops, MarcoUmdfCsrGpControl, 0u, 8u);
        return MARCO_STATUS_DEVICE_NOT_CONNECTED;
    }
    return MarcoUmdfUpdateCsr(io, ops, MarcoUmdfCsrGpControl, 0u, 8u);
}

static inline int32_t MarcoUmdfStartFirmware(void *io, const MarcoUmdfBootIoOps *ops,
    const MarcoUmdfAweStage *stage, int *dmaExposed)
{
    uint64_t contextPhys, imlPhys, startUs;
    uint32_t gp, sbConfig;
    int32_t status;
    if (!stage || !dmaExposed || *dmaExposed) return MARCO_STATUS_INVALID_PARAMETER;
    gp = ops->read32(io, MarcoUmdfCsrGpControl);
    if (MarcoUmdfCsrBad(gp)) return MARCO_STATUS_DEVICE_NOT_CONNECTED;
    if (!(gp & 0x08000000u)) return MARCO_STATUS_DEVICE_POWERED_OFF;

    status = MarcoUmdfGrabMac(io, ops);
    if (status != 0) return status;
    if (!ops->write32(io, MarcoUmdfCsrPeriphReadAddr, MarcoUmdfPrphSbModifyCfgFlag)) {
        (void)MarcoUmdfUpdateCsr(io, ops, MarcoUmdfCsrGpControl, 0u, 8u);
        return MARCO_STATUS_DEVICE_NOT_CONNECTED;
    }
    sbConfig = ops->read32(io, MarcoUmdfCsrPeriphReadData);
    if (MarcoUmdfCsrBad(sbConfig) || sbConfig == MarcoUmdfSbCfgResidesInRom) {
        (void)MarcoUmdfUpdateCsr(io, ops, MarcoUmdfCsrGpControl, 0u, 8u);
        return MarcoUmdfCsrBad(sbConfig) ? MARCO_STATUS_DEVICE_NOT_CONNECTED : MARCO_STATUS_DEVICE_BUSY;
    }

    contextPhys = stage->controls[MarcoAweControlContext].physical;
    imlPhys = stage->firmware[MarcoAx101BootBufferCount - 1].physical;
    ops->memoryBarrier(io);
    *dmaExposed = 1;
    if (!ops->write32(io, MarcoUmdfCsrContextAddr, (uint32_t)contextPhys) ||
        !ops->write32(io, MarcoUmdfCsrContextAddr + 4u, (uint32_t)(contextPhys >> 32)) ||
        !ops->write32(io, MarcoUmdfCsrImlAddr, (uint32_t)imlPhys) ||
        !ops->write32(io, MarcoUmdfCsrImlAddr + 4u, (uint32_t)(imlPhys >> 32)) ||
        !ops->write32(io, MarcoUmdfCsrImlSize, MarcoGen3ImImageBytes)) {
        (void)MarcoUmdfUpdateCsr(io, ops, MarcoUmdfCsrGpControl, 0u, 8u);
        return MARCO_STATUS_DEVICE_NOT_CONNECTED;
    }
    status = MarcoUmdfUpdateCsr(io, ops, MarcoUmdfCsrHwIf, 2u, 0u);
    if (status == 0) {
        (void)ops->write32(io, MarcoUmdfCsrHwCauses, 2u);
        (void)ops->write32(io, MarcoUmdfCsrPeriphWriteAddr, MarcoUmdfPrphCpuRun);
        (void)ops->write32(io, MarcoUmdfCsrPeriphWriteData, 1u);
        status = MarcoUmdfUpdateCsr(io, ops, MarcoUmdfCsrGpControl, 0u, 8u);
    } else {
        (void)MarcoUmdfUpdateCsr(io, ops, MarcoUmdfCsrGpControl, 0u, 8u);
    }
    if (status != 0) return status;

    startUs = ops->nowUs(io);
    if (startUs == UINT64_MAX) return MARCO_STATUS_UNSUCCESSFUL;
    for (;;) {
        uint32_t causes = ops->read32(io, MarcoUmdfCsrHwCauses);
        uint64_t now;
        if (MarcoUmdfCsrBad(causes)) return MARCO_STATUS_DEVICE_NOT_CONNECTED;
        if (causes & 2u) break;
        (void)ops->read32(io, MarcoUmdfCsrLastLtr);
        now = ops->nowUs(io);
        if (now == UINT64_MAX || now < startUs || now - startUs >= 100000u) break;
    }
    return MARCO_STATUS_SUCCESS;
}

static inline int32_t MarcoUmdfStopNic(void *io, const MarcoUmdfBootIoOps *ops, int dmaExposed)
{
    uint32_t gp, hwIf;
    int32_t status;
    if (!ops->present(io)) return MARCO_STATUS_DEVICE_NOT_CONNECTED;
    if (dmaExposed) {
        if (MarcoUmdfGrabMac(io, ops) == 0) {
            uint64_t start = ops->nowUs(io);
            (void)ops->write32(io, MarcoUmdfCsrPeriphWriteAddr, MarcoUmdfPrphRxConfig);
            (void)ops->write32(io, MarcoUmdfCsrPeriphWriteData, 0u);
            while (start != UINT64_MAX) {
                uint32_t rxStatus;
                uint64_t now;
                (void)ops->write32(io, MarcoUmdfCsrPeriphReadAddr, MarcoUmdfPrphRxStatus);
                rxStatus = ops->read32(io, MarcoUmdfCsrPeriphReadData);
                if (MarcoUmdfCsrBad(rxStatus) || (rxStatus & (1u << 31))) break;
                now = ops->nowUs(io);
                if (now == UINT64_MAX || now < start || now - start >= 1000u) break;
                ops->sleepUs(io, 5u);
            }
            (void)MarcoUmdfUpdateCsr(io, ops, MarcoUmdfCsrGpControl, 0u, 8u);
        }
    } else {
        hwIf = ops->read32(io, MarcoUmdfCsrHwIf);
        if (MarcoUmdfCsrBad(hwIf)) return MARCO_STATUS_DEVICE_NOT_CONNECTED;
        if (!(hwIf & 0x400000u)) return MARCO_STATUS_DEVICE_BUSY;
    }

    status = MarcoUmdfRequestReset(io, ops, 0x200u);
    if (status == 0) status = MarcoUmdfPollCsr(io, ops, MarcoUmdfCsrReset, 0x100u, 0x100u, 5000u);
    if (status != 0) return status;

    status = MarcoUmdfRequestReset(io, ops, 0x80u);
    if (status != 0) return status;
    ops->sleepUs(io, 6000u);
    status = MarcoUmdfPollCsr(io, ops, MarcoUmdfCsrReset, 0x282u, 0u, 2000u);
    if (status != 0) return status;

    gp = ops->read32(io, MarcoUmdfCsrGpControl);
    if (MarcoUmdfCsrBad(gp)) return MARCO_STATUS_DEVICE_NOT_CONNECTED;
    if (gp & 4u) {
        hwIf = ops->read32(io, MarcoUmdfCsrHwIf);
        if (MarcoUmdfCsrBad(hwIf)) return MARCO_STATUS_DEVICE_NOT_CONNECTED;
        if (hwIf & 0x400000u) {
            status = MarcoUmdfUpdateCsr(io, ops, MarcoUmdfCsrGpControl, 0u, 4u);
            if (status != 0) return status;
        }
    }
    return MARCO_STATUS_SUCCESS;
}

static inline int32_t MarcoUmdfAwaitAlive(void *io, const MarcoUmdfBootIoOps *ops,
    MarcoUmdfAweStage *stage, MarcoAx101AliveInfo *alive)
{
    uint64_t startUs = ops->nowUs(io);
    const uint64_t timeoutUs = 2000000u;
    int posted = 0;
    uint16_t postedProducer = 0;
    if (startUs == UINT64_MAX) return MARCO_STATUS_UNSUCCESSFUL;
    for (;;) {
        uint64_t now = ops->nowUs(io);
        uint64_t remaining;
        uint32_t waitSlice, events;
        if (!ops->present(io)) return MARCO_STATUS_DEVICE_NOT_CONNECTED;
        if (now == UINT64_MAX || now < startUs) return MARCO_STATUS_UNSUCCESSFUL;
        if (now - startUs >= timeoutUs) return MARCO_STATUS_IO_TIMEOUT;
        remaining = timeoutUs - (now - startUs);
        waitSlice = remaining > 20000u ? 20000u : (uint32_t)remaining;
        events = ops->waitIrqs(io, waitSlice);
        if (events & MarcoIrqError) return MARCO_STATUS_DEVICE_HARDWARE_ERROR;
        if (events & MarcoIrqRfKill) return MARCO_STATUS_DEVICE_POWERED_OFF;
        if ((events & MarcoIrqMacReady) && !posted) {
            postedProducer = stage->rxState.producer;
            ops->memoryBarrier(io);
            if (!ops->write32(io, MarcoUmdfCsrRxDoorbell, postedProducer))
                return MARCO_STATUS_DEVICE_NOT_CONNECTED;
            stage->postedRx = postedProducer;
            posted = 1;
        }
        if (posted) {
            MarcoRxAliveBatchResult rxResult = MarcoUmdfAweDrainFirstAlive(stage, alive);
            if (stage->rxState.producer != postedProducer) {
                postedProducer = stage->rxState.producer;
                ops->memoryBarrier(io);
                if (!ops->write32(io, MarcoUmdfCsrRxDoorbell, postedProducer))
                    return MARCO_STATUS_DEVICE_NOT_CONNECTED;
                stage->postedRx = postedProducer;
            }
            if (rxResult == MarcoRxAliveBatchDelivered) {
                if (alive->status != 0xcafeu) return MARCO_STATUS_DEVICE_PROTOCOL_ERROR;
                return MARCO_STATUS_SUCCESS;
            }
            if (rxResult != MarcoRxAliveBatchPending) return MARCO_STATUS_DEVICE_PROTOCOL_ERROR;
        }
        ops->rearmIrqs(io);
    }
}

static inline int32_t MarcoUmdfPostRx(void *io, const MarcoUmdfBootIoOps *ops, uint16_t producer)
{
    uint32_t rev;
    if ((producer & 7u) || producer >= 4096u) return MARCO_STATUS_INVALID_PARAMETER;
    if (!ops->present(io)) return MARCO_STATUS_DEVICE_NOT_CONNECTED;
    rev = ops->read32(io, MarcoUmdfCsrHwRev);
    if (MarcoUmdfCsrBad(rev)) return MARCO_STATUS_DEVICE_NOT_CONNECTED;
    ops->memoryBarrier(io);
    return ops->write32(io, MarcoUmdfCsrRxDoorbell, producer) ?
        MARCO_STATUS_SUCCESS : MARCO_STATUS_DEVICE_NOT_CONNECTED;
}

static inline int32_t MarcoUmdfNotifyEmptyPnvm(void *io, const MarcoUmdfBootIoOps *ops)
{
    uint32_t gp;
    int32_t status = MarcoUmdfGrabMac(io, ops);
    if (status != 0) return status;
    gp = ops->read32(io, MarcoUmdfCsrGpControl);
    if (MarcoUmdfCsrBad(gp)) status = MARCO_STATUS_DEVICE_NOT_CONNECTED;
    else if (!(gp & 0x08000000u)) status = MARCO_STATUS_DEVICE_POWERED_OFF;
    else if (!ops->write32(io, MarcoUmdfCsrPeriphWriteAddr, MarcoUmdfPrphIsr6Doorbell) ||
             !ops->write32(io, MarcoUmdfCsrPeriphWriteData, 1u << 20))
        status = MARCO_STATUS_DEVICE_NOT_CONNECTED;
    if (status == 0) return MarcoUmdfUpdateCsr(io, ops, MarcoUmdfCsrGpControl, 0u, 8u);
    (void)MarcoUmdfUpdateCsr(io, ops, MarcoUmdfCsrGpControl, 0u, 8u);
    return status;
}

static inline int32_t MarcoUmdfReadLocalAddress(void *io, const MarcoUmdfBootIoOps *ops, uint8_t mac[6])
{
    uint32_t rev, rf, first, last;
    if (!mac) return MARCO_STATUS_INVALID_PARAMETER;
    memset(mac, 0, 6);
    if (!ops->present(io)) return MARCO_STATUS_DEVICE_NOT_CONNECTED;
    rev = ops->read32(io, MarcoUmdfCsrHwRev);
    rf = ops->read32(io, MarcoUmdfCsrRfId);
    if (MarcoUmdfCsrBad(rev) || MarcoUmdfCsrBad(rf)) return MARCO_STATUS_DEVICE_NOT_CONNECTED;
    if (rev != 0x430u || rf != 0x0010c000u) return MARCO_STATUS_DEVICE_CONFIGURATION_ERROR;
    first = ops->read32(io, MarcoStrapMac0);
    last = ops->read32(io, MarcoStrapMac1);
    if (MarcoDecodeFactoryMac(first, last, mac)) return MARCO_STATUS_SUCCESS;
    first = ops->read32(io, MarcoOtpMac0);
    last = ops->read32(io, MarcoOtpMac1);
    return MarcoDecodeFactoryMac(first, last, mac) ?
        MARCO_STATUS_SUCCESS : MARCO_STATUS_DEVICE_CONFIGURATION_ERROR;
}

/* Sample GP2 with a user-mode syscall bracket (<= 2500 us). */
static inline int32_t MarcoUmdfSampleClock(void *io, const MarcoUmdfBootIoOps *ops,
    uint32_t *gp2, uint64_t *stamp100ns)
{
    uint64_t beforeUs, afterUs;
    uint32_t raw;
    int32_t status;
    if (!gp2 || !stamp100ns) return MARCO_STATUS_INVALID_PARAMETER;
    *gp2 = 0;
    *stamp100ns = 0;
    status = MarcoUmdfGrabMac(io, ops);
    if (status != 0) return status;
    beforeUs = ops->nowUs(io);
    if (!ops->write32(io, MarcoUmdfCsrPeriphReadAddr, MarcoUmdfPrphGp2Timer)) {
        (void)MarcoUmdfUpdateCsr(io, ops, MarcoUmdfCsrGpControl, 0u, 8u);
        return MARCO_STATUS_DEVICE_NOT_CONNECTED;
    }
    raw = ops->read32(io, MarcoUmdfCsrPeriphReadData);
    afterUs = ops->nowUs(io);
    status = MarcoUmdfUpdateCsr(io, ops, MarcoUmdfCsrGpControl, 0u, 8u);
    if (status != 0) return status;
    if (MarcoUmdfCsrBad(raw)) return MARCO_STATUS_DEVICE_NOT_CONNECTED;
    if (beforeUs == UINT64_MAX || afterUs == UINT64_MAX || afterUs < beforeUs ||
        afterUs - beforeUs > 2500u) return MARCO_STATUS_DEVICE_BUSY;
    *gp2 = raw;
    *stamp100ns = (beforeUs * 10u) + ((afterUs - beforeUs) * 5u);
    return MARCO_STATUS_SUCCESS;
}

static inline MarcoUmdfAliveOutcome MarcoUmdfRunAliveBoot(
    void *aweHost, const MarcoAweHostOps *aweOps,
    void *ioHost, const MarcoUmdfBootIoOps *ioOps,
    int remappingActive, int interruptsReady,
    const uint8_t *verifiedImage, size_t imageLength, const MarcoAx101FirmwareLayout *layout,
    uintptr_t *batchBuffer, size_t batchCapacity, uint64_t *pfnBitmap, size_t bitmapWords,
    MarcoUmdfAweStage *stage)
{
    MarcoUmdfAliveOutcome out;
    int claimed = 0, irqArmed = 0, dmaExposed = 0;
    int32_t stopStatus;
    memset(&out, 0, sizeof(out));

    if (remappingActive) {
        out.stage = MarcoUmdfAliveRemappingActive;
        out.ntStatus = MARCO_STATUS_NOT_SUPPORTED;
        out.buffersReleased = 1;
        return out;
    }
    if (!interruptsReady) {
        out.stage = MarcoUmdfAliveInterruptsNotReady;
        out.ntStatus = MARCO_STATUS_DEVICE_CONFIGURATION_ERROR;
        out.buffersReleased = 1;
        return out;
    }
    {
        int32_t aweStatus = MARCO_STATUS_INSUFFICIENT_RESOURCES;
        if (!MarcoUmdfAweStageFirmwareEx(aweHost, aweOps, MarcoAx101ProfileSofHr1,
                0x430u, NULL, verifiedImage, imageLength, layout,
                batchBuffer, batchCapacity, pfnBitmap, bitmapWords, stage, &aweStatus)) {
            out.stage = MarcoUmdfAliveAweStagingFailed;
            out.ntStatus = aweStatus < 0 ? aweStatus : MARCO_STATUS_INSUFFICIENT_RESOURCES;
            out.buffersReleased = (uint8_t)(stage->unreleasedPages == 0 && stage->retainedCount == 0);
            return out;
        }
    }

    out.stage = MarcoUmdfAlivePrepareNicFailed;
    out.ntStatus = MarcoUmdfPrepareNic(ioHost, ioOps, &claimed);
    if (out.ntStatus == 0) {
        if (!ioOps->armIrqs(ioHost)) {
            out.ntStatus = MARCO_STATUS_DEVICE_NOT_READY;
        } else {
            irqArmed = 1;
            out.stage = MarcoUmdfAliveStartFailed;
            out.ntStatus = MarcoUmdfStartFirmware(ioHost, ioOps, stage, &dmaExposed);
            if (out.ntStatus == 0) {
                out.stage = MarcoUmdfAliveWaitFailed;
                out.ntStatus = MarcoUmdfAwaitAlive(ioHost, ioOps, stage, &out.alive);
                if (out.ntStatus == 0) {
                    out.aliveDelivered = 1;
                    out.stage = MarcoUmdfAliveSucceeded;
                }
            }
        }
    }

    if (irqArmed) ioOps->disarmIrqs(ioHost);
    if (claimed || dmaExposed) {
        stopStatus = MarcoUmdfStopNic(ioHost, ioOps, dmaExposed);
        if (stopStatus != 0 && dmaExposed) {
            /* Retain AWE physical pages if DMA stop cannot be confirmed. */
            stage->pinnedForDmaSafety = 1;
            out.stage = MarcoUmdfAliveStopUnconfirmed;
            out.ntStatus = stopStatus;
        } else if (stopStatus != 0 && out.ntStatus == 0) {
            out.stage = MarcoUmdfAliveStopUnconfirmed;
            out.ntStatus = stopStatus;
        }
    }
    out.buffersReleased = (uint8_t)MarcoUmdfAweRelease(stage);
    return out;
}

#endif

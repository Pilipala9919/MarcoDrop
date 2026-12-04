/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef MARCODROP_AX101_FIRMWARE_LAYOUT_H
#define MARCODROP_AX101_FIRMWARE_LAYOUT_H

#include "profile.h"
#include "alive.h"
#include <stddef.h>
#include <string.h>

/* Index into the input file, never a device or bus address. */
typedef struct MarcoAx101FirmwareSection {
    uint32_t fileOffset;
    uint32_t length;
} MarcoAx101FirmwareSection;

enum { MarcoAx101Lmac, MarcoAx101Umac, MarcoAx101Paging, MarcoAx101GroupCount };
enum { MarcoAx101SectionsPerGroup = 64 };

typedef struct MarcoAx101FirmwareGroup {
    uint32_t count;
    uint32_t bytes;
    MarcoAx101FirmwareSection sections[MarcoAx101SectionsPerGroup];
} MarcoAx101FirmwareGroup;

typedef struct MarcoAx101FirmwareLayout {
    uint32_t versionMinor;
    uint8_t aliveNotificationVersion, pnvmNotificationVersion;
    uint8_t rxMpduNotificationVersion;
    uint8_t txCommandVersion, phyContextCommandVersion, rlcConfigCommandVersion;
    uint8_t hasCdbCapabilityWord, bindingCdbSupport, cdbSupport;
    uint8_t hasMldCapabilityWord, mldSupport, stationExplicitMfp;
    uint8_t macConfigVersion, linkConfigVersion, hasSmartFifoApiWord, smartFifoOffload;
    uint8_t stationConfigVersion, stationRemoveVersion, rateConfigVersion;
    uint8_t scdQueueVersion, scdQueueResponse, txResponseVersion;
    uint8_t txAntennaVersion, hasPhySku, imageTxAntennas, imageRxAntennas;
    uint8_t btConfigVersion, hasBtCapabilityWord, btMplut;
    uint8_t socLatencySupport, socConfigVersion, scanRequestVersion;
    uint8_t mccCmdVersion, mccReplyVersion, larSupport, mccApi, mcc11ax;
    uint8_t hasLarWord, hasMccApiWord;
    uint8_t tempThresholdVersion, devicePowerVersion, dtsVersion, dtsResponse, ctKillNotificationVersion;
    uint8_t fwCtKill, fwTempThresholds, ctdpSupport, setLtrGen2;
    MarcoAx101FirmwareGroup groups[MarcoAx101GroupCount];
    MarcoAx101FirmwareSection iml;
} MarcoAx101FirmwareLayout;

static inline uint32_t MarcoAx101FwWord(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/* CMD_VERSIONS entries contain opcode, group, command ABI and notification
 * ABI. These three commands are optional for boot and independently checked
 * before using the corresponding AWDL operations. Never infer an ABI from an
 * opcode in a different group or from the protocol version of a reply. */
static inline int MarcoAx101ReadAwdlCommandVersions(const uint8_t *rows, size_t len,
    MarcoAx101FirmwareLayout *layout)
{
    size_t i;
    unsigned seen = 0;
    if (len % 4u) return 0;
    for (i = 0; i < len; i += 4) {
        uint8_t *version;
        unsigned bit;
        if (rows[i] == 0x1c && rows[i + 1] == 1) {
            version = &layout->txCommandVersion; bit = 1;
            layout->txResponseVersion = rows[i + 3];
        } else if (rows[i] == 8 && rows[i + 1] == 1) {
            version = &layout->phyContextCommandVersion; bit = 2;
        } else if (rows[i] == 8 && rows[i + 1] == 5) {
            version = &layout->rlcConfigCommandVersion; bit = 4;
        } else if (rows[i] == 0x0a && rows[i + 1] == 3) {
            version = &layout->stationConfigVersion; bit = 8;
            if (rows[i + 2] == 0) return 0;
        } else if (rows[i] == 0x0c && rows[i + 1] == 3) {
            version = &layout->stationRemoveVersion; bit = 16;
            if (rows[i + 2] == 0) return 0;
        } else if (rows[i] == 0x0f && rows[i + 1] == 5) {
            version = &layout->rateConfigVersion; bit = 32;
        } else if (rows[i] == 0x17 && rows[i + 1] == 5) {
            version = &layout->scdQueueVersion; bit = 64;
            layout->scdQueueResponse = rows[i + 3];
        } else if (rows[i] == 0x98 && rows[i + 1] == 1) {
            version = &layout->txAntennaVersion; bit = 128;
        } else if (rows[i] == 0x9b && rows[i + 1] == 1) {
            version = &layout->btConfigVersion; bit = 256;
        } else if (rows[i] == 1 && rows[i + 1] == 2) {
            version = &layout->socConfigVersion; bit = 512;
        } else if (rows[i] == 0x0d && rows[i + 1] == 1) {
            version = &layout->scanRequestVersion; bit = 1024;
        } else if (rows[i] == 0xc8 && rows[i + 1] == 1) {
            version = &layout->mccCmdVersion; bit = 2048;
            layout->mccReplyVersion = rows[i + 3];
        } else if (rows[i] == 8 && rows[i + 1] == 3) {
            version = &layout->macConfigVersion; bit = 4096;
        } else if (rows[i] == 9 && rows[i + 1] == 3) {
            version = &layout->linkConfigVersion; bit = 8192;
        } else if (rows[i] == 4 && rows[i + 1] == 4) {
            version = &layout->tempThresholdVersion; bit = 16384;
        } else if (rows[i] == 0x77 && rows[i + 1] == 1) {
            version = &layout->devicePowerVersion; bit = 32768;
        } else if (!rows[i] && rows[i + 1] == 4) {
            version = &layout->dtsVersion; bit = 65536;
            layout->dtsResponse = rows[i + 3];
        } else if (rows[i] == 0xfe && rows[i + 1] == 4) {
            bit = 131072;
            if (seen & bit) return 0;
            seen |= bit;
            layout->ctKillNotificationVersion = rows[i + 3];
            continue;
        } else if (rows[i] == 0xfe && rows[i + 1] == 12) {
            bit = 262144;
            if (seen & bit) return 0;
            seen |= bit;
            layout->pnvmNotificationVersion = rows[i + 3];
            continue;
        } else continue;
        if (seen & bit) return 0;
        seen |= bit;
        *version = rows[i + 2];
    }
    return 1;
}

/* Helpers describe support in the file, independent of radio readiness,
 * country authorisation, station binding, and live command completion. */
static inline int MarcoAx101SupportsAwdlPhy(const MarcoAx101FirmwareLayout *layout)
{
    return layout && layout->phyContextCommandVersion == 4 && layout->rlcConfigCommandVersion == 2 &&
        layout->hasCdbCapabilityWord && layout->bindingCdbSupport && !layout->cdbSupport;
}

static inline int MarcoAx101SupportsAwdlUnicast(const MarcoAx101FirmwareLayout *layout)
{
    return MarcoAx101SupportsAwdlPhy(layout) && layout->txCommandVersion == 10;
}

/* Scope: the published 89.6b44fa0b.0 So/HR file. The caller must separately
 * verify the trusted full-file digest and keep the input stable for the whole
 * call. Layout is caller-owned and must not alias the input. Zero return leaves
 * an empty layout. Neither section payloads nor firmware destination addresses
 * are exposed through this API.
 *
 * Data format facts: Linux v6.12 iwlwifi/fw/file.h (runtime TLV and separators),
 * iwl-drv.c (regular image records 19 and 24, four-byte TLV alignment),
 * pcie/ctxt-info.c and pcie/ctxt-info-gen3.c (three ordered section lists),
 * iwl-context-info.h (64 entries per list). No device operations are performed.
 */
static inline int MarcoAx101ReadFirmwareLayout(MarcoAx101Profile profile,
    const uint8_t *file, size_t fileLength, MarcoAx101FirmwareLayout *result)
{
    const uint32_t versionMinor = 0x6b44fa0bu;
    const size_t headerLength = 88;
    size_t cursor = headerLength;
    unsigned groupIndex = MarcoAx101Lmac;
    int sawVersion = 0, sawCpuCount = 0, sawPagingSize = 0;
    uint32_t pagingSize = 0;
    if (!result) return 0;
    memset(result, 0, sizeof(*result));
    if (!MarcoAx101FirmwarePrefix(profile) || !file ||
        fileLength < headerLength || fileLength > 1530736u)
        return 0;
    if (MarcoAx101FwWord(file) != 0 || MarcoAx101FwWord(file + 4) != 0x0a4c5749u ||
        MarcoAx101FwWord(file + 72) != 89 || MarcoAx101FwWord(file + 76) != versionMinor)
        return 0;

    while (cursor < fileLength) {
        const uint8_t *value;
        size_t valueStart, padded;
        uint32_t kind, length;
        if (fileLength - cursor < 8) goto invalid;
        kind = MarcoAx101FwWord(file + cursor);
        length = MarcoAx101FwWord(file + cursor + 4);
        valueStart = cursor + 8;
        if (length > fileLength - valueStart) goto invalid;
        padded = ((size_t)length + 3u) & ~(size_t)3u;
        if (padded > fileLength - valueStart) goto invalid;
        value = file + valueStart;
        cursor = valueStart + padded;

        if (kind == 36) {
            if (sawVersion || length != 12 || MarcoAx101FwWord(value) != 89 ||
                MarcoAx101FwWord(value + 4) != versionMinor || MarcoAx101FwWord(value + 8) != 0)
                goto invalid;
            sawVersion = 1;
        } else if (kind == 23) {
            if (result->hasPhySku || length != 4) goto invalid;
            result->hasPhySku = 1;
            result->imageTxAntennas = (uint8_t)((MarcoAx101FwWord(value) >> 16) & 15u);
            result->imageRxAntennas = (uint8_t)((MarcoAx101FwWord(value) >> 20) & 15u);
        } else if (kind == 48) {
            if (result->aliveNotificationVersion ||
                !MarcoAx101ReadAliveVersionTable(value, length, &result->aliveNotificationVersion) ||
                result->aliveNotificationVersion != MarcoAx101AliveVersion ||
                !MarcoAx101ReadLegacyNotifVersion(value, length, 0xc1, &result->rxMpduNotificationVersion) ||
                result->rxMpduNotificationVersion != 5 ||
                !MarcoAx101ReadAwdlCommandVersions(value, length, result)) goto invalid;
        } else if (kind == 29) {
            if (length != 8) goto invalid;
            if (MarcoAx101FwWord(value) == 0) {
                if (result->hasMccApiWord) goto invalid;
                result->hasMccApiWord = 1;
                result->mccApi = (uint8_t)((MarcoAx101FwWord(value + 4) >> 9) & 1);
            } else if (MarcoAx101FwWord(value) == 2) {
                if (result->hasSmartFifoApiWord) goto invalid;
                result->hasSmartFifoApiWord = 1;
                result->smartFifoOffload = (uint8_t)((MarcoAx101FwWord(value + 4) >> 4) & 1);
            }
        } else if (kind == 30) {
            /* ENABLED_CAPABILITIES, one indexed little-endian u32 per TLV.
             * Word 1 contains BINDING_CDB_SUPPORT (bit 39), CDB_SUPPORT (40). */
            if (length != 8) goto invalid;
            if (MarcoAx101FwWord(value) == 0) {
                if (result->hasLarWord) goto invalid;
                result->hasLarWord = 1;
                result->larSupport = (uint8_t)((MarcoAx101FwWord(value + 4) >> 1) & 1);
            } else if (MarcoAx101FwWord(value) == 1) {
                uint32_t bits = MarcoAx101FwWord(value + 4);
                if (result->hasCdbCapabilityWord) goto invalid;
                result->hasCdbCapabilityWord = 1;
                result->socLatencySupport = (uint8_t)((bits >> 5) & 1);
                result->bindingCdbSupport = (uint8_t)((bits >> 7) & 1);
                result->cdbSupport = (uint8_t)((bits >> 8) & 1);
                result->setLtrGen2 = (uint8_t)((bits >> 18) & 1);
            } else if (MarcoAx101FwWord(value) == 2) {
                if (result->hasBtCapabilityWord) goto invalid;
                result->hasBtCapabilityWord = 1;
                result->fwCtKill = (uint8_t)((MarcoAx101FwWord(value + 4) >> 10) & 1);
                result->fwTempThresholds = (uint8_t)((MarcoAx101FwWord(value + 4) >> 11) & 1);
                result->ctdpSupport = (uint8_t)((MarcoAx101FwWord(value + 4) >> 12) & 1);
                result->mcc11ax = (uint8_t)((MarcoAx101FwWord(value + 4) >> 25) & 1);
                result->btMplut = (uint8_t)((MarcoAx101FwWord(value + 4) >> 3) & 1);
            } else if (MarcoAx101FwWord(value) == 3) {
                if (result->hasMldCapabilityWord) goto invalid;
                result->hasMldCapabilityWord = 1;
                result->mldSupport = (uint8_t)((MarcoAx101FwWord(value + 4) >> 14) & 1);
                result->stationExplicitMfp = (uint8_t)((MarcoAx101FwWord(value + 4) >> 18) & 1);
            }
        } else if (kind == 27) {
            if (sawCpuCount || length != 4 || MarcoAx101FwWord(value) != 2) goto invalid;
            sawCpuCount = 1;
        } else if (kind == 32) {
            if (sawPagingSize || length != 4) goto invalid;
            pagingSize = MarcoAx101FwWord(value);
            if (!pagingSize || pagingSize % 4096u != 0 || pagingSize > fileLength) goto invalid;
            sawPagingSize = 1;
        } else if (kind == 52) {
            /* The complete value is the opaque IML. Its length in this exact
             * published profile provides an upper bound, not a generic hardware limit. */
            if (result->iml.length || length == 0 || length > 13944u) goto invalid;
            result->iml.fileOffset = (uint32_t)valueStart;
            result->iml.length = length;
        } else if (kind == 19 || kind == 24) {
            MarcoAx101FirmwareGroup *group = &result->groups[groupIndex];
            uint32_t sectionTag;
            if (length <= 4) goto invalid;
            sectionTag = MarcoAx101FwWord(value);
            if (sectionTag == 0xffffccccu || sectionTag == 0xaaaabbbbu) {
                /* The pinned image has a single zero word behind each separator. */
                if (length != 8 || MarcoAx101FwWord(value + 4) != 0 || group->count == 0) goto invalid;
                if (groupIndex == MarcoAx101Lmac && sectionTag == 0xffffccccu) groupIndex = MarcoAx101Umac;
                else if (groupIndex == MarcoAx101Umac && sectionTag == 0xaaaabbbbu) groupIndex = MarcoAx101Paging;
                else goto invalid;
            } else {
                MarcoAx101FirmwareSection *section;
                if (group->count >= MarcoAx101SectionsPerGroup) goto invalid;
                section = &group->sections[group->count++];
                section->fileOffset = (uint32_t)(valueStart + 4);
                section->length = length - 4;
                group->bytes += section->length;
            }
        }
    }

    /* The first paging entry in this format carries CSS; the remaining
     * entries together contain the declared paging data bytes. */
    if (!sawVersion || !sawCpuCount || !sawPagingSize || !result->iml.length ||
        result->aliveNotificationVersion != MarcoAx101AliveVersion || groupIndex != MarcoAx101Paging ||
        result->groups[MarcoAx101Paging].count < 2 ||
        result->groups[MarcoAx101Paging].bytes - result->groups[MarcoAx101Paging].sections[0].length != pagingSize)
        goto invalid;
    result->versionMinor = versionMinor;
    return 1;

invalid:
    memset(result, 0, sizeof(*result));
    return 0;
}

#endif

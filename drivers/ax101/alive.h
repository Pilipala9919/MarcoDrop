/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef MARCODROP_AX101_ALIVE_H
#define MARCODROP_AX101_ALIVE_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

enum {
    MarcoAx101AliveCommand = 1,
    MarcoAx101AliveVersion = 6,
    MarcoAx101AlivePayloadBytes = 144
};

typedef enum MarcoAx101AliveResult {
    MarcoAx101AliveMalformed = 0,
    MarcoAx101AliveUnrelated,
    MarcoAx101AliveUnsupportedVersion,
    MarcoAx101AliveFirmwareError,
    MarcoAx101AliveUnknownStatus,
    MarcoAx101AliveOk
} MarcoAx101AliveResult;

typedef struct MarcoAx101AliveInfo {
    uint16_t status, flags;
    uint32_t lmacMajor[2], lmacMinor[2];
    uint32_t umacMajor, umacMinor;
    uint8_t needsPnvm, hasOemSku;
} MarcoAx101AliveInfo;

/* File format: Linux v6.12 iwlwifi/fw/file.h, iwl_fw_cmd_version.
 * Input is the value of the CMD_VERSIONS TLV in a separately pinned image.
 * cmd, group, cmd_ver, notif_ver are distinct octets. Do not infer a default
 * notification version from file API, command version, or packet length. */
static inline int MarcoAx101ReadLegacyNotifVersion(const uint8_t *rows,
    size_t length, uint8_t opcode, uint8_t *version)
{
    uint8_t foundVersion = 0;
    int found = 0;
    size_t offset;
    if (!version) return 0;
    *version = 0;
    if (!rows || length % 4 != 0) return 0;
    for (offset = 0; offset < length; offset += 4) {
        if (rows[offset] != opcode || rows[offset + 1] != 0) continue;
        if (found) return 0;
        found = 1;
        foundVersion = rows[offset + 3];
    }
    if (!found) return 0;
    *version = foundVersion;
    return 1;
}

static inline int MarcoAx101ReadAliveVersionTable(const uint8_t *rows, size_t length, uint8_t *version)
{
    return MarcoAx101ReadLegacyNotifVersion(rows, length, MarcoAx101AliveCommand, version);
}

static inline uint16_t MarcoAx101AliveLe16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static inline uint32_t MarcoAx101AliveLe32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
        ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/* Decode one transport packet, starting at len_n_flags. packetBytes is the
 * readable buffer extent; trailing receive-buffer padding is permitted.
 * The caller must independently establish NIC RX origin, boot generation and
 * firmware identity. Bytes alone, even an exact match, cannot establish them.
 * info must be distinct from the input. Only formatted ALIVE results return
 * status/flags. Versions are exposed only if the firmware reported success.
 *
 * ABI: Linux v6.12 iwlwifi/iwl-trans.h, fw/api/{commands,cmdhdr,alive}.h.
 * fw/notif-wait.c matches legacy command IDs against wire groups 0 and 1.
 * mvm/fw.c accepts a v6 payload at least sizeof(iwl_alive_ntf_v6) bytes long
 * and tests status for 0xcafe. Neither a zero second LMAC slot nor the RF-kill
 * flag indicates a malformed ALIVE. Report both slots without inferring active
 * processors, successful radio setup or later readiness to transfer data. */
static inline MarcoAx101AliveResult MarcoAx101DecodeAlive(uint8_t notificationVersion,
    const uint8_t *packet, size_t packetBytes, MarcoAx101AliveInfo *info)
{
    const size_t lengthWordBytes = 4, commandHeaderBytes = 4;
    const size_t firstLmacOffset = 4, lmacBytes = 48;
    const size_t umacOffset = firstLmacOffset + 2 * lmacBytes;
    const uint8_t *payload;
    size_t frameBytes, i;
    if (!info) return MarcoAx101AliveMalformed;
    memset(info, 0, sizeof(*info));
    if (!packet || packetBytes < lengthWordBytes) return MarcoAx101AliveMalformed;
    frameBytes = MarcoAx101AliveLe32(packet) & 0x3fffu;
    if (frameBytes < commandHeaderBytes || frameBytes > packetBytes - lengthWordBytes)
        return MarcoAx101AliveMalformed;
    if (packet[4] != MarcoAx101AliveCommand || packet[5] > 1 ||
        !(MarcoAx101AliveLe16(packet + 6) & 0x8000u))
        return MarcoAx101AliveUnrelated;
    if (notificationVersion != MarcoAx101AliveVersion) return MarcoAx101AliveUnsupportedVersion;
    if (frameBytes - commandHeaderBytes < MarcoAx101AlivePayloadBytes)
        return MarcoAx101AliveMalformed;
    payload = packet + lengthWordBytes + commandHeaderBytes;
    info->status = MarcoAx101AliveLe16(payload);
    info->flags = MarcoAx101AliveLe16(payload + 2);
    if (info->status == 0xdeadu) return MarcoAx101AliveFirmwareError;
    if (info->status != 0xcafeu) return MarcoAx101AliveUnknownStatus;
    for (i = 0; i < 2; ++i) {
        const uint8_t *lmac = payload + firstLmacOffset + i * lmacBytes;
        info->lmacMajor[i] = MarcoAx101AliveLe32(lmac);
        info->lmacMinor[i] = MarcoAx101AliveLe32(lmac + 4);
    }
    info->umacMajor = MarcoAx101AliveLe32(payload + umacOffset);
    info->umacMinor = MarcoAx101AliveLe32(payload + umacOffset + 4);
    /* v6 SKU_ID starts at offset 116. iwl_pnvm_load skips the platform
     * data handshake only when all three words are zero. Only the third
     * word selects the OEM UEFI image. Do not persist the SKU itself. */
    info->hasOemSku = (uint8_t)!!MarcoAx101AliveLe32(payload + 124);
    info->needsPnvm = (uint8_t)!!(MarcoAx101AliveLe32(payload + 116) |
        MarcoAx101AliveLe32(payload + 120) | MarcoAx101AliveLe32(payload + 124));
    return MarcoAx101AliveOk;
}

#endif

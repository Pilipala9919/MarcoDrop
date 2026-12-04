/* SPDX-License-Identifier: GPL-3.0-only */
#include "../../drivers/ax101/alive.h"
#include <stdio.h>
#include <stdlib.h>

static void require(int ok, const char *why)
{
    if (!ok) {
        fprintf(stderr, "ALIVE check failed: %s\n", why);
        exit(1);
    }
}

static void checkVersions(void)
{
    uint8_t version;
    const uint8_t rows[] = {1,1,4,9, 1,0,99,6, 2,0,8,5, 1,0,99,6};
    require(MarcoAx101ReadAliveVersionTable(rows, 12, &version) && version == 6,
        "version belongs to notification byte in legacy group");
    require(!MarcoAx101ReadAliveVersionTable(rows, 11, &version) && !version, "incomplete row");
    require(!MarcoAx101ReadAliveVersionTable(rows, sizeof rows, &version) && !version, "duplicate entry");
    require(!MarcoAx101ReadAliveVersionTable(rows, 4, &version) && !version, "absent legacy entry");
    require(!MarcoAx101ReadAliveVersionTable(NULL, 4, &version), "null table");
    require(!MarcoAx101ReadAliveVersionTable(rows, 4, NULL), "null version receiver");
}

static void synthetic(void)
{
    /* One 152-byte RX packet, an unaligned start and 8 accessible padding bytes. */
    uint8_t storage[161] = {0};
    uint8_t *p = storage + 1, *payload = p + 8;
    const size_t packetBytes = 152;
    MarcoAx101AliveInfo info, empty;
    size_t n;
    memset(&empty, 0, sizeof empty);
    p[0] = 148;  /* excludes the length word, includes the 4-byte command header */
    p[2] = 3; p[3] = 0xc0; /* queue and transport flags are not length bits */
    p[4] = 1; p[7] = 0x80;
    payload[0] = 0xfe; payload[1] = 0xca;
    payload[4] = 0x6b; payload[7] = 0xfe; payload[8] = 0x21;
    payload[52] = 0xa6; payload[56] = 0x88;
    payload[100] = 0x34; payload[104] = 0x78; payload[107] = 0xfe;
    require(MarcoAx101DecodeAlive(6, p, packetBytes, &info) == MarcoAx101AliveOk, "synthetic v6");
    require(info.status == 0xcafe && info.flags == 0 && info.lmacMajor[0] == 0xfe00006bu &&
        info.lmacMinor[0] == 0x21 && info.lmacMajor[1] == 0xa6 && info.lmacMinor[1] == 0x88 &&
        info.umacMajor == 0x34 && info.umacMinor == 0xfe000078u, "little-endian version fields");
    memset(payload + 116, 0, 12);
    require(MarcoAx101DecodeAlive(6, p, packetBytes, &info) == MarcoAx101AliveOk && !info.needsPnvm,
        "zero SKU does not require the PNVM handshake");
    for (n = 0; n < 12; ++n) {
        payload[116 + n] = 1;
        require(MarcoAx101DecodeAlive(6, p, packetBytes, &info) == MarcoAx101AliveOk && info.needsPnvm &&
            info.hasOemSku == (n >= 8), "only the third populated SKU word selects the OEM image");
        payload[116 + n] = 0;
    }
    for (n = 0; n < packetBytes; ++n) {
        memset(&info, 0xa5, sizeof info);
        require(MarcoAx101DecodeAlive(6, p, n, &info) == MarcoAx101AliveMalformed &&
            memcmp(&info, &empty, sizeof info) == 0, "short readable buffer restores empty result");
    }
    p[0] = 147;
    require(MarcoAx101DecodeAlive(6, p, 160, &info) == MarcoAx101AliveMalformed,
        "padding cannot complete a short declared ALIVE payload");
    p[0] = 3;
    require(MarcoAx101DecodeAlive(6, p, 160, &info) == MarcoAx101AliveMalformed, "short command header");
    p[0] = 156;
    require(MarcoAx101DecodeAlive(6, p, 160, &info) == MarcoAx101AliveOk, "compatible v6 suffix");
    p[0] = 148;
    require(MarcoAx101DecodeAlive(6, p, 160, &info) == MarcoAx101AliveOk, "external padding");
    p[5] = 1;
    require(MarcoAx101DecodeAlive(6, p, 160, &info) == MarcoAx101AliveOk, "long legacy wire group");
    p[5] = 2;
    require(MarcoAx101DecodeAlive(6, p, 160, &info) == MarcoAx101AliveUnrelated, "another group");
    p[5] = 0; p[4] = 2;
    require(MarcoAx101DecodeAlive(6, p, 160, &info) == MarcoAx101AliveUnrelated, "another opcode");
    p[4] = 1; p[7] = 0;
    require(MarcoAx101DecodeAlive(6, p, 160, &info) == MarcoAx101AliveUnrelated, "solicited response");
    p[7] = 0x80;
    require(MarcoAx101DecodeAlive(0, p, 160, &info) == MarcoAx101AliveUnsupportedVersion &&
        MarcoAx101DecodeAlive(5, p, 160, &info) == MarcoAx101AliveUnsupportedVersion &&
        MarcoAx101DecodeAlive(99, p, 160, &info) == MarcoAx101AliveUnsupportedVersion,
        "missing declaration, older ABI, and command version cannot select v6");
    memset(payload + 52, 0, 48); payload[2] = 1;
    require(MarcoAx101DecodeAlive(6, p, 160, &info) == MarcoAx101AliveOk && info.flags == 1 &&
        !info.lmacMajor[1], "optional second LMAC and reported RF-kill flag");
    payload[0] = 0xad; payload[1] = 0xde;
    require(MarcoAx101DecodeAlive(6, p, 160, &info) == MarcoAx101AliveFirmwareError &&
        info.status == 0xdead && info.flags == 1 && !info.umacMajor, "firmware-declared error");
    payload[0] = 0xca; payload[1] = 0xfe;
    require(MarcoAx101DecodeAlive(6, p, 160, &info) == MarcoAx101AliveUnknownStatus &&
        info.status == 0xfeca && !info.lmacMajor[0], "swapped status is not success");
    require(MarcoAx101DecodeAlive(6, NULL, 160, &info) == MarcoAx101AliveMalformed, "null packet");
    require(MarcoAx101DecodeAlive(6, p, 160, NULL) == MarcoAx101AliveMalformed, "null output");
}

/* The caller separately pins the complete firmware digest. Verify the known
 * table at its exact position in that image without treating it as an RX. */
static void reference(const char *path)
{
    FILE *f;
    uint8_t tlv[8 + 868], version;
#ifdef _MSC_VER
    require(fopen_s(&f, path, "rb") == 0, "open firmware");
#else
    f = fopen(path, "rb");
    require(f != NULL, "open firmware");
#endif
    require(fseek(f, 0, SEEK_END) == 0 && ftell(f) == 1530736L, "known reference file size");
    require(fseek(f, 168L, SEEK_SET) == 0 && fread(tlv, 1, sizeof tlv, f) == sizeof tlv,
        "read pinned command versions");
    fclose(f);
    require(MarcoAx101AliveLe32(tlv) == 48 && MarcoAx101AliveLe32(tlv + 4) == 868,
        "pinned CMD_VERSIONS TLV header");
    require(MarcoAx101ReadAliveVersionTable(tlv + 8, sizeof tlv - 8, &version) &&
        version == MarcoAx101AliveVersion, "image-declared ALIVE notification version");
    puts("Pinned firmware CMD_VERSIONS declares ALIVE notification v6.");
}

int main(int argc, char **argv)
{
    require(argc == 1 || argc == 2, "usage: alive_checks [reference.ucode]");
    checkVersions();
    synthetic();
    if (argc == 2) reference(argv[1]);
    puts("ALIVE decoder checks passed (offline synthetic RX).");
    return 0;
}

/* SPDX-License-Identifier: GPL-3.0-only */
#include "../../drivers/ax101/firmware_layout.h"
#include <stdio.h>
#include <stdlib.h>

static void require(int ok, const char *description)
{
    if (!ok) {
        fprintf(stderr, "Firmware directory check failed: %s\n", description);
        exit(1);
    }
}

static void word(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

typedef struct Fixture {
    uint8_t data[24576];
    size_t end;
} Fixture;

/* Construct metadata plus zero-filled opaque spans. Return the TLV header
 * position so the tests can corrupt one structural field at a time. */
static size_t record(Fixture *f, uint32_t kind, uint32_t length, uint32_t first)
{
    const size_t start = f->end;
    const size_t end = start + 8 + ((length + 3u) & ~3u);
    require(end <= sizeof f->data, "test fixture overflow");
    word(f->data + start, kind); word(f->data + start + 4, length);
    memset(f->data + start + 8, 0, end - start - 8);
    if (length >= 4) word(f->data + start + 8, first);
    f->end = end;
    return start;
}

static void reject(MarcoAx101Profile profile, const uint8_t *data, size_t n, const char *description)
{
    MarcoAx101FirmwareLayout output, empty;
    memset(&empty, 0, sizeof empty);
    memset(&output, 0xa5, sizeof output);
    require(!MarcoAx101ReadFirmwareLayout(profile, data, n, &output), description);
    require(memcmp(&output, &empty, sizeof empty) == 0, "failure exposed partial directory");
}

static void synthetic(void)
{
    Fixture f = {{0}, 88};
    MarcoAx101FirmwareLayout decoded;
    size_t version, paging, lmac, cpuMarker, pagingMarker, last, extension, savedEnd, iml, extra;
    size_t commandVersions, capabilities;
    unsigned k;
    const MarcoAx101Profile profile = MarcoAx101ProfileSoHr1;
    word(f.data + 4, 0x0a4c5749); word(f.data + 72, 89); word(f.data + 76, 0x6b44fa0b);
    version = record(&f, 36, 12, 89); word(f.data + version + 12, 0x6b44fa0b);
    commandVersions = record(&f, 48, 20, 0x06630001);
    word(f.data + commandVersions + 12, 0x056300c1);
    word(f.data + commandVersions + 16, 0x070a011c);
    word(f.data + commandVersions + 20, 0x00040108);
    word(f.data + commandVersions + 24, 0x00020508);
    capabilities = record(&f, 30, 8, 1);
    word(f.data + capabilities + 12, 0x80);
    record(&f, 27, 4, 2);
    paging = record(&f, 32, 4, 4096);
    iml = record(&f, 52, 3, 0);
    lmac = record(&f, 19, 7, 0x1234);
    /* Same marker value in INIT and sniffer images must not split the runtime image. */
    record(&f, 20, 8, 0xffffcccc); record(&f, 34, 8, 0xaaaabbbb);
    cpuMarker = record(&f, 24, 8, 0xffffcccc);
    record(&f, 24, 11, 0x9000);
    pagingMarker = record(&f, 19, 8, 0xaaaabbbb);
    record(&f, 19, 5, 0x6000);
    last = record(&f, 19, 4100, 0x8000);
    extension = record(&f, 250, 1, 0);
    require(MarcoAx101ReadFirmwareLayout(profile, f.data, f.end, &decoded), "synthetic directory");
    require(MarcoAx101SupportsAwdlPhy(&decoded) && MarcoAx101SupportsAwdlUnicast(&decoded),
            "AWDL directory feature versions");
    require(decoded.iml.fileOffset == iml + 8 && decoded.iml.length == 3, "whole IML value without alignment bytes");
    require(decoded.groups[0].count == 1 && decoded.groups[0].bytes == 3 &&
            decoded.groups[0].sections[0].fileOffset == lmac + 12, "LMAC file offsets");
    require(decoded.groups[1].count == 1 && decoded.groups[1].bytes == 7, "secure runtime records");
    require(decoded.groups[2].count == 2 && decoded.groups[2].sections[1].length == 4096 &&
            decoded.groups[2].sections[1].fileOffset == last + 12, "paging and input order");
    reject(MarcoAx101ProfileOtherRadio, f.data, f.end, "ineligible hardware");
    reject(profile, NULL, f.end, "null input");
    reject(profile, f.data, 80, "partial file header");
    reject(profile, f.data, f.end + 1, "partial trailing TLV header");
    reject(profile, f.data, f.end - 1, "missing TLV alignment byte");
    word(f.data + 72, 88); reject(profile, f.data, f.end, "different header API"); word(f.data + 72, 89);
    word(f.data + version + 12, 7); reject(profile, f.data, f.end, "mismatched version"); word(f.data + version + 12, 0x6b44fa0b);
    word(f.data + paging + 8, 4097); reject(profile, f.data, f.end, "paging alignment"); word(f.data + paging + 8, 4096);
    word(f.data + paging + 8, 8192); reject(profile, f.data, f.end, "paging data size"); word(f.data + paging + 8, 4096);
    reject(profile, f.data, cpuMarker, "missing CPU separator");
    reject(profile, f.data, pagingMarker, "missing paging separator");
    word(f.data + cpuMarker + 8, 0xaaaabbbb); reject(profile, f.data, f.end, "reversed markers"); word(f.data + cpuMarker + 8, 0xffffcccc);
    word(f.data + pagingMarker + 12, 1); reject(profile, f.data, f.end, "invalid separator"); word(f.data + pagingMarker + 12, 0);
    word(f.data + extension + 4, UINT32_MAX); reject(profile, f.data, f.end, "overlong TLV"); word(f.data + extension + 4, 1);
    savedEnd = f.end;
    word(f.data + commandVersions, 250); reject(profile, f.data, f.end, "absent ALIVE version table"); word(f.data + commandVersions, 48);
    f.data[commandVersions + 11] = 5; reject(profile, f.data, f.end, "different ALIVE ABI"); f.data[commandVersions + 11] = 6;
    f.data[commandVersions + 15] = 4; reject(profile, f.data, f.end, "different RX MPDU ABI"); f.data[commandVersions + 15] = 5;
    f.data[commandVersions + 13] = 1; reject(profile, f.data, f.end, "wrong RX MPDU group"); f.data[commandVersions + 13] = 0;
    f.data[commandVersions + 17] = 5;
    require(MarcoAx101ReadFirmwareLayout(profile, f.data, f.end, &decoded) &&
            !decoded.txCommandVersion && MarcoAx101SupportsAwdlPhy(&decoded) && !MarcoAx101SupportsAwdlUnicast(&decoded),
            "other-group TX row never activates unicast");
    f.data[commandVersions + 17] = 1;
    f.data[commandVersions + 18] = 7; f.data[commandVersions + 19] = 10;
    require(MarcoAx101ReadFirmwareLayout(profile, f.data, f.end, &decoded) && decoded.txCommandVersion == 7 &&
            !MarcoAx101SupportsAwdlUnicast(&decoded), "TX notification does not identify the command ABI");
    word(f.data + commandVersions + 16, 0x070a011c);
    f.data[commandVersions + 25] = 1;
    reject(profile, f.data, f.end, "duplicate PHY_CONTEXT versions"); f.data[commandVersions + 25] = 5;
    f.data[commandVersions + 26] = 3;
    require(MarcoAx101ReadFirmwareLayout(profile, f.data, f.end, &decoded) &&
            !MarcoAx101SupportsAwdlPhy(&decoded), "RLC v3 unsupported by the narrow controller");
    f.data[commandVersions + 26] = 2;
    word(f.data + capabilities + 12, 0x180u);
    require(MarcoAx101ReadFirmwareLayout(profile, f.data, f.end, &decoded) && decoded.cdbSupport &&
            !MarcoAx101SupportsAwdlPhy(&decoded), "CDB radio requires a different LMAC policy");
    word(f.data + capabilities + 12, 0x80);
    word(f.data + capabilities + 8, 0);
    require(MarcoAx101ReadFirmwareLayout(profile, f.data, f.end, &decoded) && !decoded.hasCdbCapabilityWord &&
            !MarcoAx101SupportsAwdlPhy(&decoded), "absent CDB capability word leaves PHY unavailable");
    word(f.data + capabilities + 8, 1);
    record(&f, 30, 8, 1); reject(profile, f.data, f.end, "duplicate CDB capability word"); f.end = savedEnd;
    record(&f, 30, 4, 0); reject(profile, f.data, f.end, "truncated capability word"); f.end = savedEnd;
    record(&f, 48, 4, 0x06630001); reject(profile, f.data, f.end, "duplicate command versions table"); f.end = savedEnd;
    record(&f, 27, 4, 2); reject(profile, f.data, f.end, "duplicate CPU declaration"); f.end = savedEnd;
    record(&f, 52, 3, 0); reject(profile, f.data, f.end, "duplicate IML"); f.end = savedEnd;
    word(f.data + iml, 250);
    reject(profile, f.data, f.end, "absent IML");
    record(&f, 52, 0, 0); reject(profile, f.data, f.end, "empty IML"); f.end = savedEnd;
    record(&f, 52, 13945, 0); reject(profile, f.data, f.end, "IML above profile bound"); f.end = savedEnd;
    extra = record(&f, 52, 13944, 0);
    require(MarcoAx101ReadFirmwareLayout(profile, f.data, f.end, &decoded) &&
            decoded.iml.length == 13944 && decoded.iml.fileOffset == extra + 8, "IML bound inclusive");
    reject(profile, f.data, f.end - 1, "truncated IML payload");
    f.end = savedEnd; word(f.data + iml, 52);
    word(f.data + lmac, 20); reject(profile, f.data, f.end, "empty first group"); word(f.data + lmac, 19);
    f.end = cpuMarker;
    for (k = 0; k < 64; ++k) record(&f, 19, 5, k);
    record(&f, 19, 8, 0xffffcccc);
    record(&f, 19, 5, 1); record(&f, 19, 8, 0xaaaabbbb);
    record(&f, 19, 5, 1); record(&f, 19, 4100, 2);
    reject(profile, f.data, f.end, "more than 64 entries in one group");
}

/* Optional offline cross-check for the published file. Verify its full hash
 * independently before running; this program checks only directory facts. */
static void reference(const char *path)
{
    const size_t size = 1530736;
    FILE *stream;
    uint8_t *file;
    MarcoAx101FirmwareLayout layout;
    const uint32_t counts[] = {15, 15, 20};
    const uint32_t bytes[] = {441392, 419328, 620152};
    const uint32_t starts[] = {1572, 490820, 910356};
    const uint32_t ends[] = {420412, 884080, 1502064};
    const MarcoAx101Profile target = MarcoAx101ResolveProfile(0x8086, 0x7a70, 0x8086, 0x0244,
        0x11, 0x00000430u, 0x0010c000u); /* Previously logged local hardware identity. */
    size_t g;
#ifdef _MSC_VER
    require(fopen_s(&stream, path, "rb") == 0, "open reference file");
#else
    stream = fopen(path, "rb"); require(stream != NULL, "open reference file");
#endif
    file = (uint8_t *)malloc(size); require(file != NULL, "allocate test file");
    require(fread(file, 1, size, stream) == size && fgetc(stream) == EOF && !ferror(stream), "reference length");
    fclose(stream);
    require(target == MarcoAx101ProfileSofHr1, "locally observed SoF/HR1 profile");
    require(MarcoAx101ReadFirmwareLayout(target, file, size, &layout), "public reference file");
    require(layout.versionMinor == 0x6b44fa0b && layout.aliveNotificationVersion == 6, "reference version and ALIVE ABI");
    require(layout.iml.fileOffset == 443140u && layout.iml.length == 13944u, "reference IML file bounds");
    printf("IML: file offset %u, %u bytes.\n", layout.iml.fileOffset, layout.iml.length);
    require(layout.rxMpduNotificationVersion == 5, "reference RX MPDU notification version");
    printf("Pinned firmware declares RX MPDU notification v%u.\n", (unsigned)layout.rxMpduNotificationVersion);
    require(layout.txCommandVersion == 10 && layout.phyContextCommandVersion == 4 && layout.rlcConfigCommandVersion == 2 &&
            layout.hasCdbCapabilityWord && layout.bindingCdbSupport && !layout.cdbSupport &&
            MarcoAx101SupportsAwdlUnicast(&layout), "reference TX / PHY / RLC ABIs and CDB capabilities");
    puts("Pinned firmware declares TX v10, PHY_CONTEXT v4, RLC_CONFIG v2, binding-CDB and single LMAC.");
    for (g = 0; g < 3; ++g) {
        const MarcoAx101FirmwareGroup *group = &layout.groups[g];
        require(group->count == counts[g] && group->bytes == bytes[g], "reference group geometry");
        require(group->sections[0].fileOffset == starts[g] &&
                group->sections[group->count - 1].fileOffset == ends[g], "reference group bounds");
        printf("Group %u: %u sections, %u bytes.\n", (unsigned)g, group->count, group->bytes);
    }
    free(file);
}

int main(int argc, char **argv)
{
    if (argc > 2) return 2;
    synthetic();
    if (argc == 2) reference(argv[1]);
    puts("AX101 firmware directory checks passed.");
    return 0;
}

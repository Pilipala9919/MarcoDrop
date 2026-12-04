/* SPDX-License-Identifier: GPL-3.0-only */
#include "../../drivers/ax101/awdl_phy.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>

static MarcoAwdlPhyPolicy policy(void)
{
    MarcoAwdlPhyPolicy p = {0};
    const uint8_t channels[] = {6, 11, 44, 149};
    size_t i;
    p.generation = 1;
    p.rxAntennaMask = 3;
    for (i = 0; i < sizeof(channels); ++i)
        p.allowed[channels[i] / 8u] |= (uint8_t)(1u << (channels[i] % 8u));
    return p;
}

static void issueGeometry(MarcoAwdlPhyState *s, const MarcoAwdlPhyPolicy *p, uint8_t seq,
    uint8_t action, uint8_t channel, uint8_t width, uint8_t control)
{
    MarcoAwdlPhyCommand cmd;
    uint8_t expected[40] = {8, 1, 0, 0, 32, 0, 0, 0};
    expected[2] = seq;
    if (action) {
        expected[12] = action;
        expected[16] = channel;
        expected[20] = (uint8_t)(channel <= 13);
        expected[21] = width; expected[22] = control;
    } else {
        expected[1] = 5;
        expected[7] = 2;
        expected[12] = 6;
        expected[13] = 0x14;
    }
    assert(!MarcoAwdlPhyCanUse(s, p, channel));
    assert(!MarcoAwdlPhyNext(s, p, 256, &cmd));
    assert(MarcoAwdlPhyNext(s, p, seq, &cmd));
    assert(memcmp(cmd.bytes, expected, sizeof(expected)) == 0);
    assert(!MarcoAwdlPhyNext(s, p, seq, &cmd));
}

static void issue(MarcoAwdlPhyState *s, const MarcoAwdlPhyPolicy *p, uint8_t seq,
    uint8_t action, uint8_t channel)
{
    issueGeometry(s, p, seq, action, channel, 0, 0);
}

static void complete(MarcoAwdlPhyState *s, const MarcoAwdlPhyPolicy *p, uint8_t seq,
    uint8_t group, int withStatus)
{
    uint8_t ack[12] = {4, 0, 0, 0, 8};
    MarcoAwdlPhyCommand cmd;
    ack[0] = withStatus ? 8 : 4;
    ack[5] = group;
    ack[6] = (uint8_t)(seq - 1);
    assert(!MarcoAwdlPhyCompleteRx(s, p, ack, sizeof(ack)));
    ack[6] = seq; ack[7] = 0x80;
    assert(!MarcoAwdlPhyCompleteRx(s, p, ack, sizeof(ack)));
    ack[7] = 0; ack[2] = 1;
    assert(!MarcoAwdlPhyCompleteRx(s, p, ack, sizeof(ack)));
    ack[2] = 0;
    assert(MarcoAwdlPhyCompleteRx(s, p, ack, sizeof(ack)) == 1);
    assert(MarcoAwdlPhyCompleteRx(s, p, ack, sizeof(ack)) == 0);
    assert(!MarcoAwdlPhyNext(s, p, seq, &cmd));
}

static void transitions(void)
{
    MarcoAwdlPhyPolicy p = policy();
    MarcoAwdlPhyState s = {0};
    assert(MarcoAwdlPhyBegin(&s, &p, 6));
    issue(&s, &p, 254, 1, 6); complete(&s, &p, 254, 0, 0);
    issue(&s, &p, 255, 0, 6); complete(&s, &p, 255, 5, 1);
    assert(MarcoAwdlPhyCanUse(&s, &p, 6));
    assert(MarcoAwdlPhyBegin(&s, &p, 6) && s.phase == MarcoPhyIdle);
    assert(!MarcoAwdlPhyBegin(&s, &p, 36) && MarcoAwdlPhyCanUse(&s, &p, 6));
    assert(MarcoAwdlPhyBegin(&s, &p, 11) && !MarcoAwdlPhyCanUse(&s, &p, 6));
    issue(&s, &p, 0, 2, 11); complete(&s, &p, 0, 1, 0);
    issue(&s, &p, 1, 0, 11); complete(&s, &p, 1, 5, 0);
    assert(MarcoAwdlPhyCanUse(&s, &p, 11));
    assert(MarcoAwdlPhyBegin(&s, &p, 44));
    issue(&s, &p, 2, 3, 44); complete(&s, &p, 2, 1, 0);
    issue(&s, &p, 3, 1, 44); complete(&s, &p, 3, 1, 0);
    issue(&s, &p, 4, 0, 44); complete(&s, &p, 4, 5, 0);
    assert(MarcoAwdlPhyCanUse(&s, &p, 44));
    assert(MarcoAwdlPhyBegin(&s, &p, 149));
    issue(&s, &p, 5, 2, 149); complete(&s, &p, 5, 1, 0);
    issue(&s, &p, 6, 0, 149); complete(&s, &p, 6, 5, 0);
    assert(MarcoAwdlPhyCanUse(&s, &p, 149));
    p.generation++;
    assert(!MarcoAwdlPhyCanUse(&s, &p, 149));
    assert(!MarcoAwdlPhyBegin(&s, &p, 6) && s.phase == MarcoPhyFault);
}

static void negatives(void)
{
    MarcoAwdlPhyPolicy p = policy(), wrong = p;
    MarcoAwdlPhyState s = {0}, copy;
    MarcoAwdlPhyCommand cmd;
    uint8_t ack[12] = {8, 0, 0, 0, 8, 1, 7, 0, 0, 0, 0, 0};
    unsigned i;
    const uint8_t invalid[] = {0, 14, 35, 41, 68, 99, 148, 150, 178, 255};
    memset(wrong.allowed, 0xff, sizeof(wrong.allowed));
    for (i = 0; i < sizeof(invalid); ++i) assert(!MarcoAwdlPhyPermitted(&wrong, invalid[i]));
    memset(wrong.allowed, 0, sizeof(wrong.allowed));
    assert(!MarcoAwdlPhyBegin(&s, &wrong, 6));
    wrong = p; wrong.generation = 0; assert(!MarcoAwdlPhyBegin(&s, &wrong, 6));
    wrong = p; wrong.rxAntennaMask = 0; assert(!MarcoAwdlPhyBegin(&s, &wrong, 6));
    wrong.rxAntennaMask = 8; assert(!MarcoAwdlPhyBegin(&s, &wrong, 6));
    assert(MarcoAwdlPhyBegin(&s, &p, 6));
    copy = s; wrong = p; wrong.allowed[0] = 0;
    assert(!MarcoAwdlPhyNext(&copy, &wrong, 7, &cmd) && copy.phase == MarcoPhyFault);
    issue(&s, &p, 7, 1, 6);
    assert(!MarcoAwdlPhyBegin(&s, &p, 44));
    for (i = 0; i < 6; ++i) {
        uint8_t bad[sizeof(ack)];
        size_t cap = sizeof(bad);
        copy = s;
        memcpy(bad, ack, sizeof(bad));
        switch (i) {
        case 0: bad[8] = 1; break; /* firmware status */
        case 1: bad[0] = 7; break;
        case 2: cap--; break;     /* declared payload is truncated */
        case 3: bad[4] = 9; break;
        case 4: bad[5] = 5; break;
        case 5: bad[4] = 2; bad[6] = 9; bad[7] = 0x80; break; /* REPLY_ERROR */
        }
        assert(MarcoAwdlPhyCompleteRx(&copy, &p, bad, cap) == -1);
        assert(!MarcoAwdlPhyCanUse(&copy, &p, 6) && copy.phase == MarcoPhyFault);
        assert(!MarcoAwdlPhyBegin(&copy, &p, 6) && !MarcoAwdlPhyNext(&copy, &p, 8, &cmd));
    }
    copy = s; wrong = p; wrong.generation++;
    assert(MarcoAwdlPhyCompleteRx(&copy, &wrong, ack, sizeof(ack)) == -1);
    copy = s; MarcoAwdlPhyInvalidate(&copy);
    assert(!MarcoAwdlPhyCompleteRx(&copy, &p, ack, sizeof(ack)) && !copy.confirmed);
    complete(&s, &p, 7, 1, 0);
    issue(&s, &p, 8, 0, 6);
    ack[6] = 8; /* PHY cannot acknowledge RLC */
    assert(MarcoAwdlPhyCompleteRx(&s, &p, ack, sizeof(ack)) == -1);
}

static void wideChannels(void)
{
    /* Independent expected centers in increasing frequency. Every index
     * exercises the exact 40 bytes of both commands emitted for that primary. */
    static const uint8_t centers[] = {42, 58, 106, 122, 138, 155, 171};
    static const uint8_t control[] = {1, 0, 4, 5};
    static const uint8_t badPrimaries[] = {1, 6, 35, 42, 65, 96, 145, 155, 180};
    size_t block, slot;
    MarcoAwdlPhyState s = {0}, copy;
    MarcoAwdlPhyPolicy p = policy(), wrong;
    MarcoAwdlPhyCommand ignored;
    uint8_t seq = 1, k;
    uint8_t ack[] = {4, 0, 0, 0, 8, 5, 1, 0};
    for (block = 0; block < sizeof(centers); ++block) {
        unsigned first = centers[block] - 6u;
        for (slot = 0; slot < 4; ++slot) {
            unsigned primary = first + 4u * (unsigned)slot;
            p.allowed[primary / 8u] |= (uint8_t)(1u << (primary % 8u));
        }
        for (slot = 0; slot < 4; ++slot) {
            uint8_t primary = (uint8_t)(first + 4u * (unsigned)slot);
            assert(!MarcoAwdlPhyPermittedClass(&p, primary, 128)); /* no width grant */
            p.allowed80[primary / 8u] |= (uint8_t)(1u << (primary % 8u));
            assert(MarcoAwdlPhyPermittedClass(&p, primary, 128));
            for (k = 0; k < 4; ++k) {
                unsigned denied = first + 4u * k;
                wrong = p;
                wrong.allowed[denied / 8u] &= (uint8_t)~(1u << (denied % 8u));
                assert(!MarcoAwdlPhyPermittedClass(&wrong, primary, 128));
            }
            assert(MarcoAwdlPhyBeginClass(&s, &p, primary, 128));
            assert(!MarcoAwdlPhyCanUseClass(&s, &p, primary, 128));
            issueGeometry(&s, &p, seq, block == 0 && slot == 0 ? 1 : 2, primary, 2, control[slot]);
            complete(&s, &p, seq++, 1, 0);
            assert(!MarcoAwdlPhyCanUseClass(&s, &p, primary, 128));
            issue(&s, &p, seq, 0, primary);
            complete(&s, &p, seq++, 5, 0);
            assert(MarcoAwdlPhyCanUseClass(&s, &p, primary, 128) && !MarcoAwdlPhyCanUse(&s, &p, primary));
            assert(!MarcoAwdlPhyCanUseClass(&s, &p, primary, MarcoAwdlPhy20Class(primary)));
            assert(MarcoAwdlPhyBeginClass(&s, &p, primary, 128) && s.phase == MarcoPhyIdle);
        }
    }
    memset(wrong.allowed, 0xff, sizeof(wrong.allowed)); memset(wrong.allowed80, 0xff, sizeof(wrong.allowed80));
    for (slot = 0; slot < sizeof(badPrimaries); ++slot)
        assert(!MarcoAwdlPhyPermittedClass(&wrong, badPrimaries[slot], 128));
    assert(!MarcoAwdlPhyBeginClass(&s, &p, 44, 129)); /* 160 MHz */
    assert(!MarcoAwdlPhyBeginClass(&s, &p, 44, 130)); /* 80+80 */
    assert(!MarcoAwdlPhyBeginClass(&s, &p, 44, 133)); /* 6 GHz */
    assert(MarcoAwdlPhyBegin(&s, &p, 177) && !s.confirmed); /* same primary, different width */
    issue(&s, &p, seq, 2, 177); complete(&s, &p, seq++, 1, 0);
    issue(&s, &p, seq, 0, 177); complete(&s, &p, seq++, 5, 0);
    assert(MarcoAwdlPhyCanUseClass(&s, &p, 177, 125) && !MarcoAwdlPhyCanUseClass(&s, &p, 177, 128));
    assert(MarcoAwdlPhyBegin(&s, &p, 6));
    issue(&s, &p, seq, 3, 6); complete(&s, &p, seq++, 1, 0);
    issue(&s, &p, seq, 1, 6); complete(&s, &p, seq++, 1, 0);
    issue(&s, &p, seq, 0, 6); complete(&s, &p, seq++, 5, 0);
    assert(MarcoAwdlPhyBeginClass(&s, &p, 44, 128));
    issueGeometry(&s, &p, seq, 3, 44, 2, 4); complete(&s, &p, seq++, 1, 0);
    issueGeometry(&s, &p, seq, 1, 44, 2, 4); complete(&s, &p, seq++, 1, 0);
    wrong = p; wrong.allowed[36 / 8] &= (uint8_t)(0xffu ^ (1u << (36 % 8)));
    copy = s; assert(!MarcoAwdlPhyNext(&copy, &wrong, seq, &ignored) && copy.phase == MarcoPhyFault);
    issue(&s, &p, seq, 0, 44); ack[6] = seq;
    copy = s; assert(MarcoAwdlPhyCompleteRx(&copy, &wrong, ack, sizeof(ack)) == -1);
    complete(&s, &p, seq++, 5, 0);
    assert(!MarcoAwdlPhyCanUseClass(&s, &wrong, 44, 128));
    wrong = p; wrong.allowed80[44 / 8] = 0;
    assert(!MarcoAwdlPhyCanUseClass(&s, &wrong, 44, 128));
    assert(MarcoAwdlPhyBegin(&s, &p, 44));
    issue(&s, &p, seq, 2, 44); complete(&s, &p, seq++, 1, 0);
    issue(&s, &p, seq, 0, 44); complete(&s, &p, seq, 5, 0);
    assert(MarcoAwdlPhyCanUseClass(&s, &p, 44, 115) && MarcoAwdlPhyCanUse(&s, &p, 44));
}

/* The build verifies the external file hash. Check the exact command-version
 * and capability facts used by this profile, without embedding firmware. */
static void reference(const char *path)
{
    const size_t size = 1530736;
    FILE *stream;
    uint8_t *file;
    size_t off = 88;
    unsigned phy = 0, rlc = 0, caps = 0;
#ifdef _MSC_VER
    assert(fopen_s(&stream, path, "rb") == 0);
#else
    stream = fopen(path, "rb"); assert(stream != NULL);
#endif
    file = (uint8_t *)malloc(size);
    assert(file != NULL && fread(file, 1, size, stream) == size && fgetc(stream) == EOF);
    assert(!ferror(stream)); fclose(stream);
    while (off < size) {
        uint32_t type, len;
        size_t i, padded;
        const uint8_t *payload;
        assert(size - off >= 8);
        type = MarcoAx101AliveLe32(file + off); len = MarcoAx101AliveLe32(file + off + 4);
        off += 8; payload = file + off;
        assert(len <= size - off);
        padded = ((size_t)len + 3u) & ~(size_t)3u;
        assert(padded <= size - off);
        if (type == 48) {
            assert(len % 4 == 0);
            for (i = 0; i < len; i += 4) {
                if (payload[i] != 8) continue;
                if (payload[i+1] == 1) { assert(payload[i+2] == 4); ++phy; }
                if (payload[i+1] == 5) { assert(payload[i+2] == 2); ++rlc; }
            }
        }
        if (type == 30 && len == 8 && MarcoAx101AliveLe32(payload) == 1) {
            const uint32_t bits = MarcoAx101AliveLe32(payload + 4);
            assert((bits & 0x180u) == 0x80u); ++caps;
        }
        off += padded;
    }
    free(file);
    assert(phy == 1 && rlc == 1 && caps == 1);
}

int main(int argc, char **argv)
{
    if (argc > 2) return 2;
    transitions();
    negatives();
    wideChannels();
    if (argc == 2) reference(argv[1]);
    puts("AX101 PHY v4 / RLC v2 command and completion checks passed (offline).");
    return 0;
}

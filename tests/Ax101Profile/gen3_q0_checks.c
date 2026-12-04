/* SPDX-License-Identifier: GPL-3.0-only */
#include "../../drivers/ax101/gen3_q0.h"
#include "../../drivers/ax101/ax101_address.h"
#include <assert.h>
#include <stdio.h>

static uint8_t descriptors[MarcoGen3CommandBytes], payloads[MarcoQ0PayloadBytes];
static const uint64_t base = 0x180000;

static uint64_t readTbAddress(const uint8_t *bytes)
{
    uint64_t value = 0;
    unsigned i;
    for (i = 0; i < 8; ++i) value |= (uint64_t)bytes[i] << (8 * i);
    return value;
}

static void testCommandLengths(void)
{
    /* Payload sizes for short init, a 20-byte boundary, one byte of tail,
     * and the current fixed 104-byte station configuration layout. */
    const size_t lengths[] = {12, 16, 20, 21, 60, 104, 216};
    uint8_t wire[MarcoQ0MaxWire];
    MarcoQ0Owner owner = {0};
    unsigned i;
    memset(descriptors, 0xa5, sizeof(descriptors));
    memset(payloads, 0xa5, sizeof(payloads));
    memset(wire, 0x74, sizeof(wire));
    for (i = 0; i < sizeof(lengths)/sizeof(lengths[0]); ++i) {
        const size_t size = lengths[i], first = size < MarcoQ0FirstBytes ? size : MarcoQ0FirstBytes;
        const uint8_t *tfd = descriptors + i * MarcoGen3CommandStride;
        const uint8_t *data = payloads + i * MarcoQ0SlotBytes;
        uint64_t slotAddress = base + i * MarcoQ0SlotBytes;
        wire[2] = (uint8_t)i; wire[3] = 0;
        wire[4] = (uint8_t)(size - 8); wire[5] = 0;
        assert(MarcoQ0Stage(&owner, wire, size, descriptors, payloads, base));
        assert(tfd[0] == (size == first ? 1 : 2) && !tfd[1]);
        assert(tfd[2] == first && !tfd[3] && readTbAddress(tfd + 4) == slotAddress);
        assert(!memcmp(data, wire, first) && data[first] == 0xa5);
        if (size == first)
            assert(!tfd[12] && !tfd[13] && !readTbAddress(tfd + 14));
        else {
            assert(tfd[12] == size - first && !tfd[13] &&
                readTbAddress(tfd + 14) == slotAddress + MarcoQ0TailOffset);
            assert(!memcmp(data + MarcoQ0TailOffset, wire + first, size - first));
            assert(data[MarcoQ0TailOffset + size - first] == 0xa5);
        }
        assert(!tfd[22] && !tfd[255] && tfd[MarcoGen3CommandStride] == 0xa5);
        assert(data[MarcoQ0SlotBytes] == 0xa5);
        ++owner.published; /* mirrors the ordered q0 doorbell publication */
        assert(MarcoQ0Confirm(&owner, i + 1, i)); /* asynchronous notification */
        assert(!MarcoQ0Stage(&owner, wire, size, descriptors, payloads, base));
        assert(!MarcoQ0Confirm(&owner, i + 2, i + 1) && !MarcoQ0Confirm(&owner, i + 1, i + 2));
        assert(MarcoQ0Confirm(&owner, i + 1, i + 1));
        assert(!MarcoQ0Confirm(&owner, i + 1, i));
    }
}

static void testSequenceAndMapping(void)
{
    uint8_t wire[MarcoQ0MaxWire] = {0x03, 0x02, 0, 0, 4};
    MarcoQ0Owner owner = {0};
    unsigned i;
    memset(descriptors, 0x7e, sizeof(descriptors));
    memset(payloads, 0x7e, sizeof(payloads));
    assert(!MarcoQ0Stage(&owner, wire, 7, descriptors, payloads, base));
    assert(!MarcoQ0Stage(&owner, wire, 11, descriptors, payloads, base));
    assert(!MarcoQ0Stage(&owner, wire, 105, descriptors, payloads, base));
    assert(!MarcoQ0Stage(&owner, wire, 12, descriptors, payloads, base + 1));
    assert(!MarcoQ0Stage(&owner, wire, 12, descriptors, payloads, UINT64_C(0xfffff000)));
    wire[3] = 1;
    assert(!MarcoQ0Stage(&owner, wire, 12, descriptors, payloads, base));
    wire[3] = 0; wire[2] = 1;
    assert(!MarcoQ0Stage(&owner, wire, 12, descriptors, payloads, base));
    assert(descriptors[0] == 0x7e && payloads[0] == 0x7e);
    for (i = 0; i < MarcoGen3CommandSlots; ++i) {
        wire[2] = (uint8_t)i;
        assert(MarcoQ0Stage(&owner, wire, 12, descriptors, payloads, base));
        ++owner.published;
        assert(MarcoQ0Confirm(&owner, i + 1, i + 1));
    }
    wire[2] = MarcoGen3CommandSlots;
    assert(MarcoQ0Stage(&owner, wire, 12, descriptors, payloads, base));
    assert(payloads[2] == MarcoGen3CommandSlots);
    owner.retired = 0;
    assert(!MarcoQ0Confirm(&owner, MarcoGen3CommandSlots, MarcoGen3CommandSlots));
}

static void testRuntimeOwnership(void)
{
    uint8_t wire[MarcoQ0MaxWire] = {9,3,0xff,0,208};
    MarcoQ0Owner owner = {0};
    unsigned i;
    owner.published = owner.retired = 65535;
    for (i=0; i<260; ++i) {
        unsigned slot = (unsigned)(owner.published % MarcoGen3CommandSlots);
        wire[2] = (uint8_t)owner.published;
        assert(MarcoQ0RuntimeShape(wire,sizeof(wire)));
        assert(MarcoQ0Stage(&owner,wire,sizeof(wire),descriptors,payloads,base));
        assert(payloads[slot*MarcoQ0SlotBytes+2] == wire[2]);
        owner.runtimePending=1; owner.runtimeGroup=3; owner.runtimeOpcode=9; ++owner.published;
        assert(!MarcoQ0RuntimeAck(&owner,3,8,wire[2]) && !MarcoQ0RuntimeAck(&owner,3,9,(uint8_t)(wire[2]+1)));
        assert(!MarcoQ0RuntimeAck(&owner,0,9,wire[2]) && !MarcoQ0Stage(&owner,wire,sizeof(wire),descriptors,payloads,base));
        assert(MarcoQ0RuntimeAck(&owner,3,9,wire[2]) && !MarcoQ0RuntimeAck(&owner,3,9,wire[2]));
    }
    wire[0]=10; assert(!MarcoQ0RuntimeShape(wire,sizeof(wire)));
    owner.published = owner.retired = UINT64_MAX;
    assert(!MarcoQ0Stage(&owner,wire,sizeof(wire),descriptors,payloads,base));
}

static void testFactoryAddress(void)
{
    const uint8_t expected[] = {0x24,0x91,0x10,0xfa,0x8b,0x17}, zero[6] = {0};
    uint8_t mac[6];
    assert(MarcoDecodeFactoryMac(0x249110fa,0xdcba8b17,mac) && !memcmp(mac,expected,6));
    assert(!MarcoDecodeFactoryMac(0x259110fa,0xdcba8b17,mac) && !memcmp(mac,zero,6));
    assert(!MarcoDecodeFactoryMac(0,0x12340000,mac) && !MarcoDecodeFactoryMac(0x249110fa,UINT32_MAX,mac));
    assert(!MarcoDecodeFactoryMac(0x5a5a5a55,0x5a5a5a55,mac));
}

int main(void)
{
    testCommandLengths();
    testSequenceAndMapping();
    testRuntimeOwnership();
    testFactoryAddress();
    puts("Gen3 q0 128-slot, 8-bit sequence and 16-bit producer wraps, runtime ownership and factory address checks passed.");
    return 0;
}

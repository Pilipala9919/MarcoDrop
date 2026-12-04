/* SPDX-License-Identifier: GPL-3.0-only */
#include "../../drivers/ax101/pci_state.h"
#include <assert.h>
#include <stdio.h>

int main(void)
{
    uint8_t cfg[256] = {0x86,0x80,0x70,0x7a,6,0,0x10,0,0x11};
    MarcoAx101PciState state;
    cfg[0x2c]=0x86; cfg[0x2d]=0x80; cfg[0x2e]=0x44; cfg[0x2f]=2;
    cfg[0x34]=0x40; cfg[0x40]=0x11; cfg[0x41]=0x80;
    cfg[0x42]=1; cfg[0x43]=0x80; cfg[0x80]=0x10;
    assert(MarcoAx101ReadPciState(cfg, sizeof(cfg), &state));
    assert(state.busMaster && state.memoryEnabled && state.twoVectorMsix);
    cfg[0x43]=0xc0; cfg[4]=2;
    assert(MarcoAx101ReadPciState(cfg, sizeof(cfg), &state));
    assert(!state.busMaster && !state.twoVectorMsix);
    cfg[0x81]=0x40;
    assert(!MarcoAx101ReadPciState(cfg, sizeof(cfg), &state) && !state.memoryEnabled);
    cfg[0x81]=0; cfg[0x34]=0xf8; cfg[0xf8]=0x11;
    assert(!MarcoAx101ReadPciState(cfg, sizeof(cfg), &state));
    cfg[0x34]=0x80;
    assert(MarcoAx101ReadPciState(cfg, sizeof(cfg), &state) && !state.twoVectorMsix);
    assert(!MarcoAx101ReadPciState(cfg, 255, &state));
    cfg[0x2e]=0x94;
    assert(!MarcoAx101ReadPciState(cfg, sizeof(cfg), &state));
    puts("AX101 PCI capability and transaction state checks passed.");
    return 0;
}

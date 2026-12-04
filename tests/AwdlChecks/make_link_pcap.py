# SPDX-License-Identifier: GPL-3.0-only
"""Write a deterministic, wholly synthetic two-peer AWDL capture for AwdlReplay."""
import argparse
from pathlib import Path
import struct


FIRST = bytes.fromhex("020000000001")
SECOND = bytes.fromhex("020000000002")
BSSID = bytes.fromhex("002500ff9473")
BROADCAST = bytes.fromhex("ffffffffffff")
# Radiotap channel field only. Primary 44, 5220 MHz, 5-GHz OFDM, no FCS.
RADIOTAP = struct.pack("<BBHIHH", 0, 0, 12, 1 << 3, 5220, 0x0140)


def header(control, source, destination, sequence):
    return struct.pack("<HH6s6s6sH", control, 0, destination, source, BSSID, sequence << 4)


def announcement(source):
    # Four 16-TU AWs per slot. Alternate 20-MHz channel 44 (class 115)
    # and channel 6 (class 81), returning to the capture channel at slot 2.
    sync = bytearray(33)
    sync[0] = 6
    struct.pack_into("<H", sync, 1, 64)
    struct.pack_into("<H", sync, 5, 16)
    sync[27] = 4
    sequence = bytes([15, 3, 0, 3, 255, 255]) + bytes([44, 115, 6, 81]) * 8
    tlv = struct.pack("<BH", 4, len(sync) + len(sequence)) + sync + sequence
    action = bytes.fromhex("7f0017f2081003").ljust(16, bytes(1))
    return header(0x00d0, source, BROADCAST, 0) + action + tlv


def link_local(mac):
    iid = bytes([mac[0] ^ 2]) + mac[1:3] + bytes.fromhex("fffe") + mac[3:]
    return bytes.fromhex("fe80000000000000") + iid


def echo(source, destination, serial, reply=False):
    # A real ICMPv6 checksum lets a PCAP reader independently decode the two
    # synthetic echo exchanges. The two payloads differ across windows.
    src, dst = link_local(source), link_local(destination)
    payload = b"MarcoDrop" + bytes([serial])
    icmp = bytearray(struct.pack("!BBHHH", 129 if reply else 128, 0, 0, 1, serial) + payload)
    pseudo = src + dst + struct.pack("!I3xB", len(icmp), 58)
    total = sum(x[0] for x in struct.iter_unpack("!H", pseudo + icmp))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    struct.pack_into("!H", icmp, 2, total ^ 0xffff)
    ip = struct.pack("!IHBB", 6 << 28, len(icmp), 58, 64) + src + dst + icmp
    llc = bytes.fromhex("aaaa030017f208000304") + struct.pack("<HH", serial, 0) + bytes.fromhex("86dd")
    return header(0x0008, source, destination, serial) + llc + ip


def write_capture(path):
    # Relative timestamps are microseconds. Both pairs are >3 TU inside
    # each peer's channel-44 slot and finish before its TX guard closes.
    records = (
        (0, announcement(FIRST)), (128, announcement(SECOND)),
        (8_000, echo(FIRST, SECOND, 1)), (12_000, echo(SECOND, FIRST, 1, reply=True)),
        (139_000, echo(FIRST, SECOND, 2)), (143_000, echo(SECOND, FIRST, 2, reply=True)),
    )
    with path.open("wb") as capture:
        capture.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 127))
        for microseconds, frame in records:
            packet = RADIOTAP + frame
            capture.write(struct.pack("<IIII", 1, microseconds, len(packet), len(packet)))
            capture.write(packet)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="output classic radiotap PCAP path")
    write_capture(parser.parse_args().output)

"""Read version metadata and SHA-256 from a local Intel iwlwifi TLV .ucode file.

The container and FW_VERSION record are defined in Linux v6.12,
drivers/net/wireless/intel/iwlwifi/fw/file.h and iwl-drv.c.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys


HEADER = struct.Struct("<II64xII8x")
TLV_HEADER = struct.Struct("<II")
VERSION_FIELDS = struct.Struct("<III")
COMMAND_VERSION_ROW = struct.Struct("<BBBB")
UCODE_MAGIC = 0x0A4C5749
FW_VERSION = 36
CMD_VERSIONS = 48
LEGACY_NOTIFICATIONS = {0x01: "alive", 0xC1: "rx_mpdu"}


def inspect_firmware(path: Path, *, notification_versions: bool = False) -> dict:
    if not stat.S_ISREG(path.stat().st_mode):
        raise ValueError("expected a regular firmware file")

    digest = hashlib.sha256()
    with path.open("rb") as stream:
        state = os.fstat(stream.fileno())
        if not stat.S_ISREG(state.st_mode):
            raise ValueError("expected a regular firmware file")
        size = state.st_size

        def read_exact(count):
            data = stream.read(count)
            if len(data) != count:
                raise ValueError("truncated firmware file")
            digest.update(data)
            return data

        zero, magic, header_version, header_build = HEADER.unpack(read_exact(HEADER.size))
        if zero != 0 or magic != UCODE_MAGIC:
            raise ValueError("unrecognized Intel iwlwifi TLV header")

        version = None
        found_table = False
        notifications = dict.fromkeys(LEGACY_NOTIFICATIONS.values())
        while stream.tell() < size:
            offset = stream.tell()
            kind, length = TLV_HEADER.unpack(read_exact(TLV_HEADER.size))
            padding = -length % 4
            remaining = length + padding
            if remaining > size - stream.tell():
                raise ValueError(f"TLV at byte {offset} extends beyond the file")
            if kind == FW_VERSION:
                if length != VERSION_FIELDS.size:
                    raise ValueError(f"invalid FW_VERSION record length at byte {offset}")
                fields = VERSION_FIELDS.unpack(read_exact(length))
                if version is not None and version != fields:
                    raise ValueError("conflicting FW_VERSION records")
                version = fields
                remaining = padding
            elif notification_versions and kind == CMD_VERSIONS:
                if found_table:
                    raise ValueError(f"repeated CMD_VERSIONS record at byte {offset}")
                if length % COMMAND_VERSION_ROW.size:
                    raise ValueError(f"invalid CMD_VERSIONS record length at byte {offset}")
                found_table = True
                while remaining:
                    chunk = read_exact(min(remaining, 4096))
                    for opcode, group, _, notif_version in COMMAND_VERSION_ROW.iter_unpack(chunk):
                        name = LEGACY_NOTIFICATIONS.get(opcode)
                        if group != 0 or name is None:
                            continue
                        if notifications[name] is not None:
                            raise ValueError(f"duplicate {name} notification version")
                        notifications[name] = notif_version
                    remaining -= len(chunk)
            # Other records are opaque. Read in bounded chunks for the file digest.
            while remaining:
                chunk = min(remaining, 65536)
                read_exact(chunk)
                remaining -= chunk
        if stream.read(1):
            raise ValueError("firmware file grew during inspection")

    version_string = None
    if version is not None:
        major, minor, local = version
        # Linux iwl-drv.c formats the local component as a u8.
        version_string = f"{major}.{minor:08x}.{local & 0xff}"
    result = {"size_bytes": size, "sha256": digest.hexdigest(), "header_version": header_version,
              "header_build": header_build, "tlv_version": version_string}
    if notification_versions:
        result["notification_versions"] = notifications
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, epilog=(
        "header_version and header_build are raw unsigned header fields. "
        "tlv_version is null when the optional FW_VERSION record is absent."))
    parser.add_argument("file", type=Path, help="path to the local .ucode file")
    parser.add_argument("--sha256", metavar="HEX", help="expected SHA-256 (64 hex digits)")
    parser.add_argument("--notification-versions", action="store_true",
                        help="include ALIVE and RX MPDU notification versions from group 0 of CMD_VERSIONS; "
                             "missing entries are null")
    args = parser.parse_args()
    if args.sha256 is not None and not re.fullmatch(r"[0-9a-fA-F]{64}", args.sha256):
        parser.error("--sha256 requires exactly 64 hexadecimal digits")
    try:
        result = inspect_firmware(args.file, notification_versions=args.notification_versions)
    except (OSError, ValueError) as error:
        print(f"Cannot inspect firmware: {error}", file=sys.stderr)
        return 1
    if args.sha256 is not None:
        result["sha256_matches"] = result["sha256"] == args.sha256.lower()
    print(json.dumps(result, indent=2))
    return 1 if result.get("sha256_matches") is False else 0


if __name__ == "__main__":
    sys.exit(main())

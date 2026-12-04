import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

from inspect_firmware import inspect_firmware


def header(version=89, build=42):
    return struct.pack("<II64sIIQ", 0, 0x0A4C5749, b"fixture", version, build, 0)


def record(kind, data):
    return struct.pack("<II", kind, len(data)) + data + bytes(-len(data) % 4)


class FirmwareTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "sample.ucode"

    def inspect(self, data, **options):
        self.path.write_bytes(data)
        return inspect_firmware(self.path, **options)

    def test_version_and_digest_include_opaque_data_and_padding(self):
        blob = (header() + record(99, b"x" * 65537)
                + record(36, struct.pack("<III", 89, 0x6B44FA0B, 3)))
        self.assertEqual(self.inspect(blob), {
            "size_bytes": len(blob), "sha256": hashlib.sha256(blob).hexdigest(),
            "header_version": 89, "header_build": 42, "tlv_version": "89.6b44fa0b.3"})

    def test_absent_version(self):
        self.assertIsNone(self.inspect(header() + record(99, b""))["tlv_version"])

    def test_notification_versions_include_only_target_rows(self):
        rows = (bytes([1, 2, 8, 99]) * 1023 + bytes([1, 0, 13, 0])
                + bytes([0xc1, 0, 64, 5]) + bytes([0xc1, 1, 64, 7]))
        blob = header() + record(48, rows) + record(99, b"x")
        result = self.inspect(blob, notification_versions=True)
        self.assertEqual(result.pop("notification_versions"), {"alive": 0, "rx_mpdu": 5})
        self.assertEqual(result, self.inspect(blob))
        self.assertEqual(result["sha256"], hashlib.sha256(blob).hexdigest())

    def test_absent_notification_rows(self):
        for payload in (b"", record(48, b""), record(48, bytes([1, 1, 4, 7]))):
            with self.subTest(payload=payload):
                result = self.inspect(header() + payload, notification_versions=True)
                self.assertEqual(result["notification_versions"], {"alive": None, "rx_mpdu": None})
        result = self.inspect(header() + record(48, bytes([1, 0, 0, 6])), notification_versions=True)
        self.assertEqual(result["notification_versions"], {"alive": 6, "rx_mpdu": None})

    def test_invalid_version_tables_only_rejected_in_opt_in_mode(self):
        unrelated = bytes([0x42, 0, 0, 3]) * 1023
        for records, message in ((record(48, b"abc"), "length"),
                                 (record(48, b"") * 2, "repeated"),
                                 (record(48, bytes([1, 0, 0, 0]) + unrelated + bytes([1, 0, 0, 6])), "duplicate"),
                                 (record(48, bytes([0xc1, 0, 0, 5]) * 2), "duplicate")):
            blob = header() + records
            with self.subTest(message=message):
                self.assertNotIn("notification_versions", self.inspect(blob))
                with self.assertRaisesRegex(ValueError, message):
                    self.inspect(blob, notification_versions=True)

    def test_notification_versions_cli(self):
        self.path.write_bytes(header() + record(48, bytes([1, 0, 0, 6])))
        result = subprocess.run([sys.executable, str(Path(__file__).with_name("inspect_firmware.py")),
                                 "--notification-versions", str(self.path)], capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(result.stdout)["notification_versions"], {"alive": 6, "rx_mpdu": None})

    def test_truncation_and_invalid_lengths(self):
        for blob in (b"", header()[:-1], header() + b"abc", header() + struct.pack("<II", 1, 0xffffffff),
                     header() + struct.pack("<II", 7, 1) + b"x", header() + record(36, bytes(8))):
            with self.subTest(size=len(blob)), self.assertRaises(ValueError):
                self.inspect(blob)

    def test_invalid_magic_and_legacy_header(self):
        for blob in (bytes(88), bytes([1]) + header()[1:]):
            with self.subTest(blob=blob), self.assertRaises(ValueError):
                self.inspect(blob)

    def test_repeated_version(self):
        first = record(36, struct.pack("<III", 89, 1, 2))
        self.assertEqual(self.inspect(header() + first + first)["tlv_version"], "89.00000001.2")
        with self.assertRaisesRegex(ValueError, "conflicting"):
            self.inspect(header() + first + record(36, struct.pack("<III", 89, 1, 3)))

    def test_cli_checksum_and_exit_codes(self):
        blob = header()
        self.path.write_bytes(blob)
        script = Path(__file__).with_name("inspect_firmware.py")
        for expected, status in ((hashlib.sha256(blob).hexdigest().upper(), 0), ("0" * 64, 1), ("xyz", 2)):
            with self.subTest(expected=expected):
                result = subprocess.run([sys.executable, str(script), str(self.path), "--sha256", expected],
                                        capture_output=True, text=True, check=False)
                self.assertEqual(result.returncode, status)
                if status != 2:
                    self.assertEqual(json.loads(result.stdout)["sha256_matches"], status == 0)
                else:
                    self.assertFalse(result.stdout)

    def test_missing_file_and_directory(self):
        with self.assertRaises(FileNotFoundError):
            inspect_firmware(self.path)
        with self.assertRaises(ValueError):
            inspect_firmware(self.path.parent)


if __name__ == "__main__":
    unittest.main()

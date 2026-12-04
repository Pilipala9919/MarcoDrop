"""Check hardware, log origin, callback format and evidence boundaries offline."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, Mock, patch

import check_linux_alive as alive


BDF = "0000:00:14.3"
PREFIX = f"iwlwifi {BDF}: "
LOAD = "loaded firmware version 89.6b44fa0b.0 so-a0-hr-b0-89.ucode op_mode iwlmvm"
CALLBACK = "iwl_alive_fn Alive ucode status 0xcafe revision 0x1 0xA"


class EvidenceTests(unittest.TestCase):
    def test_current_device_callback(self):
        result = alive.parse_messages([PREFIX + LOAD, PREFIX + CALLBACK], BDF)
        self.assertEqual(result["state"], "LinuxAliveObserved")
        self.assertEqual(result["matching_project_reference_alive_abi"], 6)

    def test_loaded_other_source_and_mentions_are_insufficient(self):
        result = alive.parse_messages([PREFIX + LOAD, "iwlwifi 0000:01:00.0: " + CALLBACK,
                                       PREFIX + "debugging " + CALLBACK,
                                       PREFIX + CALLBACK + " (example)", CALLBACK], BDF)
        self.assertEqual(result["state"], "LinuxAliveUnobserved")
        self.assertIsNone(result["alive_status"])
        self.assertIsNone(result["matching_project_reference_alive_abi"])

    def test_later_failed_callback(self):
        result = alive.parse_messages([PREFIX + CALLBACK, PREFIX + CALLBACK.replace("cafe", "dead")], BDF)
        self.assertEqual(result["state"], "LinuxAliveReportedFailure")
        self.assertEqual(result["alive_status"], "0xdead")

    def test_new_load_requires_new_observation(self):
        for new_load in [LOAD, LOAD.replace("iwlmvm", "another"), "loaded firmware version unknown"]:
            result = alive.parse_messages([PREFIX + CALLBACK, PREFIX + new_load], BDF)
            self.assertIsNone(result["alive_status"])

    def test_abi_source_is_optional(self):
        for msg in [None, LOAD.replace("89.", "90."), LOAD.replace("so-a0", "so-b0"),
                    LOAD.replace("iwlmvm", "other")]:
            lines = ([PREFIX + msg] if msg else []) + [PREFIX + CALLBACK]
            result = alive.parse_messages(lines, BDF)
            self.assertEqual(result["state"], "LinuxAliveObserved")
            self.assertIsNone(result["matching_project_reference_alive_abi"])

    def test_probe_gates_and_repeat_identity(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            efi = root / "secure"
            # Windows forbids ':' in path names. Keep real identity files and
            # simulate only the Linux directory entry returned by sysfs.
            pci = Mock()
            device = MagicMock()
            device.name = BDF
            device.__truediv__.side_effect = lambda name: root / name
            pci.iterdir.return_value = [device]
            for name, value in alive.TARGET.items():
                (device / name).write_text(hex(value), encoding="ascii")
            with patch.object(alive, "SECURE_BOOT", efi), patch.object(alive, "PCI_DEVICES", pci), \
                    patch.object(alive.sys, "platform", "linux"), \
                    patch.object(alive, "observe_log", return_value={"state": "LinuxAliveObserved"}) as log:
                self.assertEqual(alive.probe()[0]["state"], "EfiSecureBootStateUnavailable")
                efi.write_bytes(bytes(5))
                self.assertEqual(alive.probe()[0]["state"], "SecureBootOff")
                efi.write_bytes(bytes(4) + b"\x01")
                with patch.object(alive.os, "readlink", side_effect=FileNotFoundError):
                    self.assertEqual(alive.probe()[0]["state"], "IwlwifiNotBound")
                log.assert_not_called()
                with patch.object(alive.os, "readlink", side_effect=["drivers/iwlwifi", "drivers/other"]):
                    self.assertEqual(alive.probe()[0]["state"], "DeviceChangedDuringProbe")
                with patch.object(alive.os, "readlink", return_value="drivers/iwlwifi"):
                    self.assertEqual(alive.probe()[1], 0)
                (device / "subsystem_device").write_text("0x0094", encoding="ascii")
                self.assertEqual(alive.probe()[0]["state"], "TargetMissingOrAmbiguous")
                for data in [b"", bytes(4) + b"\x02", bytes(6)]:
                    efi.write_bytes(data)
                    with self.assertRaises(ValueError):
                        alive.read_secure_boot(efi)


if __name__ == "__main__":
    unittest.main()

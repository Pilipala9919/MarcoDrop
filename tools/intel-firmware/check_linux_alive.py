"""Read the current Linux boot's Intel AX101 firmware notification evidence.

Run on the physical host with its distribution iwlwifi driver. Exit 0 means
that the driver's ALIVE callback logged success, 1 means the evidence or a
prerequisite is missing, and 2 means the probe could not read required data.
The Linux callback does not print the notification ABI. It prints the status
and LMAC type/subtype, which are distinct from the notification version.
"""

import json
import os
from pathlib import Path
import re
import subprocess
import sys


SECURE_BOOT = Path("/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c")
PCI_DEVICES = Path("/sys/bus/pci/devices")
TARGET = {"vendor": 0x8086, "device": 0x7A70, "subsystem_vendor": 0x8086,
          "subsystem_device": 0x0244, "revision": 0x11}
BDF = re.compile(r"[0-9a-fA-F]{4}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-7]")
# iwl-drv.c logs the firmware TLV version, reduced filename and opmode.
LOAD = re.compile(r"loaded firmware version (\S+) (\S+) op_mode (\S+)")
# Linux v6.12 mvm/fw.c:iwl_alive_fn checks IWL_ALIVE_STATUS_OK (0xcafe).
# iwl-debug.c prefixes its debug message with the emitting function name.
ALIVE = re.compile(r"iwl_alive_fn Alive ucode status 0x([0-9a-fA-F]{4}) "
                   r"revision 0x[0-9a-fA-F]{1,2} 0x[0-9a-fA-F]{1,2}")


def match_target(device):
    return all(int((device / name).read_text(encoding="ascii").strip(), 16) == value
               for name, value in TARGET.items())


def read_secure_boot(path):
    # efivarfs stores four attribute bytes followed by the UEFI variable.
    data = path.read_bytes()
    if len(data) != 5 or data[4] not in (0, 1):
        raise ValueError("Malformed EFI SecureBoot variable")
    return bool(data[4])


def parse_messages(lines, bdf):
    prefix = f"iwlwifi {bdf}: "
    loaded, status = None, None
    for line in lines:
        if not line.startswith(prefix):
            continue
        message = line[len(prefix):].rstrip()
        if message.startswith("loaded firmware version "):
            match = LOAD.fullmatch(message)
            loaded = match.groups() if match else None
            status = None
            continue
        match = ALIVE.fullmatch(message)
        if match:
            status = int(match.group(1), 16)
    result = {"state": "LinuxAliveUnobserved", "firmware_version": loaded[0] if loaded else None,
              "alive_status": None, "matching_project_reference_alive_abi": None}
    if status is not None:
        result["alive_status"] = f"0x{status:04x}"
        result["state"] = "LinuxAliveObserved" if status == 0xcafe else "LinuxAliveReportedFailure"
        if loaded == ("89.6b44fa0b.0", "so-a0-hr-b0-89.ucode", "iwlmvm"):
            # The project independently verified the public reference image.
            # Matching its logged name/version does not hash the running image.
            result["matching_project_reference_alive_abi"] = 6
    return result


def observe_log(bdf):
    prefix = "^iwlwifi " + re.escape(bdf) + ": "
    sources = [
        ("current-boot kernel journal", ["journalctl", "--boot=0", "--dmesg", "--quiet",
          "--no-pager", "--output=cat", "--grep=" + prefix, "SYSLOG_FACILITY=0"]),
        ("current kernel message buffer", ["dmesg", "--notime", "--color=never", "--facility=kern"]),
    ]
    last = None
    for source, command in sources:
        try:
            # Keep only the target driver's fields. Do not persist a raw log.
            with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                  text=True, encoding="utf-8", errors="replace") as proc:
                result = parse_messages(proc.stdout, bdf)
                if proc.wait() != 0:
                    continue
        except OSError:
            continue
        result["source"] = source
        if result["alive_status"] or last is None or not last["firmware_version"]:
            last = result
        if result["alive_status"]:
            break
    return last or {"state": "KernelLogUnavailable"}


def probe():
    if sys.platform != "linux":
        return {"state": "LinuxPhysicalBootRequired"}, 1
    if not SECURE_BOOT.is_file():
        return {"state": "EfiSecureBootStateUnavailable"}, 1
    if not read_secure_boot(SECURE_BOOT):
        return {"state": "SecureBootOff"}, 1
    targets = []
    for device in PCI_DEVICES.iterdir():
        if not BDF.fullmatch(device.name):
            continue
        try:
            if match_target(device):
                targets.append(device)
        except FileNotFoundError:
            continue  # device disappeared during enumeration
    if len(targets) != 1:
        return {"state": "TargetMissingOrAmbiguous", "uefi_secure_boot": True}, 1
    device = targets[0]
    def bound_to_iwlwifi():
        try:
            return Path(os.readlink(device / "driver")).name == "iwlwifi"
        except FileNotFoundError:
            return False
    if not bound_to_iwlwifi():
        return {"state": "IwlwifiNotBound", "uefi_secure_boot": True}, 1
    observed = observe_log(device.name)
    if not bound_to_iwlwifi() or not match_target(device):
        return {"state": "DeviceChangedDuringProbe", "uefi_secure_boot": True}, 1
    observed["uefi_secure_boot"] = True
    observed["driver"] = "iwlwifi"
    if observed["state"] == "KernelLogUnavailable":
        return observed, 2
    return observed, 0 if observed["state"] == "LinuxAliveObserved" else 1


def main():
    try:
        result, code = probe()
    except (OSError, ValueError):
        result, code = {"state": "ProbeReadError"}, 2
    print(json.dumps(result, indent=2))
    return code


if __name__ == "__main__":
    sys.exit(main())

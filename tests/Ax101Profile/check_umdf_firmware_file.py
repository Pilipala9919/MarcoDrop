"""Run in an x64 VS developer shell: python check_umdf_firmware_file.py <pinned-ucode>."""
from pathlib import Path
import ctypes
import hashlib
import os
import subprocess
import sys
import tempfile

NAME = "iwlwifi-so-a0-hr-b0-89.ucode"
DIGEST = "ac8744414535eda690adec05ea812de15deaaeb9aed575506a9268419a0e0158"
SIZE = 1_530_736

WRAPPER = """
#define WIN32_NO_STATUS
#include <windows.h>
#undef WIN32_NO_STATUS
#include <ntstatus.h>
#ifndef NT_SUCCESS
#define NT_SUCCESS(status) (((NTSTATUS)(status)) >= 0)
#endif
#include "firmware_file.h"
__declspec(dllexport) NTSTATUS ReadImage(UCHAR **image) { return MarcoReadUmdfFirmware(image); }
__declspec(dllexport) void FreeImage(UCHAR *image) { MarcoFreeUmdfFirmware(image); }
"""


def exercise(module_dir, working_dir, firmware):
    original = firmware.read_bytes()
    assert len(original) == SIZE and hashlib.sha256(original).hexdigest() == DIGEST
    os.chdir(working_dir)
    (working_dir / NAME).write_bytes(original)
    lib = ctypes.CDLL(str(module_dir / "check.dll"))
    lib.ReadImage.argtypes = [ctypes.POINTER(ctypes.c_void_p)]
    lib.ReadImage.restype = ctypes.c_int32
    lib.FreeImage.argtypes = [ctypes.c_void_p]
    lib.FreeImage.restype = None
    assert lib.ReadImage(None) < 0
    lib.FreeImage(None)
    target = module_dir / NAME

    def reject():
        output = ctypes.c_void_p(1)
        assert lib.ReadImage(ctypes.byref(output)) < 0 and output.value is None

    reject()  # A correct file in the process working directory is insufficient.
    target.mkdir()
    reject()
    target.rmdir()
    for bad in (original[:-1], original + b"x", original[:-1] + bytes([original[-1] ^ 1])):
        target.write_bytes(bad)
        reject()
    target.write_bytes(original)
    with target.open("r+b"):
        reject()
    for _ in range(2):
        output = ctypes.c_void_p()
        assert lib.ReadImage(ctypes.byref(output)) == 0 and output.value is not None
        try:
            assert ctypes.string_at(output.value, SIZE) == original
        finally:
            lib.FreeImage(output)
    target.unlink()  # Each read has closed the file.
    print("UMDF module-relative fixed firmware passed missing, directory, length, digest, sharing and exact-byte checks.")


if __name__ == "__main__":
    if len(sys.argv) == 5 and sys.argv[1] == "--exercise":
        exercise(*(Path(arg) for arg in sys.argv[2:]))
    elif len(sys.argv) == 2:
        script = Path(__file__).resolve()
        include = script.parents[2] / "drivers" / "ax101-umdf"
        firmware = Path(sys.argv[1]).resolve(strict=True)
        with tempfile.TemporaryDirectory(prefix="marcodrop-fw-") as tmp:
            base = Path(tmp)
            module_dir, working_dir = base / "module", base / "working"
            module_dir.mkdir()
            working_dir.mkdir()
            (module_dir / "check.c").write_text(WRAPPER, encoding="ascii")
            subprocess.run(["cl", "/nologo", "/TC", "/W4", "/WX", "/LD", "/MT",
                            "/D_WIN32_WINNT=0x0A00", "/DNTDDI_VERSION=0x0A000010",
                            "/I" + str(include), "check.c", "/link", "bcrypt.lib"],
                           cwd=module_dir, check=True)
            subprocess.run([sys.executable, str(script), "--exercise", str(module_dir),
                            str(working_dir), str(firmware)], check=True)
    else:
        sys.exit(__doc__)

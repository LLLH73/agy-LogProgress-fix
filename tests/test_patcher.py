from __future__ import annotations

import os
import platform
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Optional

import agy_logprogress_fix as fixer


class CaveAssemblerTests(unittest.TestCase):
    def test_cave_stub_length_and_native_execution(self) -> None:
        stub = fixer._assemble_cave_stub(
            cave_va=0x1000,
            utf8_call_va=0x1100,
            out_ptr_off=0x48,
            out_len_off=0x30,
            last_str_off=0x88,
            flag_off=0x2F,
        )
        self.assertGreater(len(stub), 80)
        self.assertLess(len(stub) + len(fixer.MARKER), 160)

        gcc = shutil.which("gcc")
        if gcc is None and Path(r"D:\mingw64\bin\gcc.exe").is_file():
            gcc = r"D:\mingw64\bin\gcc.exe"
        if gcc is None or platform.machine().lower() not in ("amd64", "x86_64"):
            self.skipTest("x86_64 gcc not available for native stub execution test")

        c_src = Path(__file__).resolve().parent / "test_stub_exec.c"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            stub_bin = tmp_dir / "cave_stub.bin"
            exe_path = tmp_dir / ("test_stub_exec.exe" if os.name == "nt" else "test_stub_exec")
            stub_bin.write_bytes(stub)

            comp = subprocess.run(
                [gcc, "-O2", str(c_src), "-o", str(exe_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(comp.returncode, 0, f"gcc failed:\n{comp.stderr}")

            run = subprocess.run(
                [str(exe_path), str(stub_bin)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(run.returncode, 0, f"native stub test failed:\n{run.stdout}\n{run.stderr}")
            self.assertIn("ALL NATIVE STUB TESTS PASSED", run.stdout)


class ContainerParserTests(unittest.TestCase):
    def test_rejects_non_binary_data(self) -> None:
        with self.assertRaises(fixer.PatchError):
            fixer.parse_binary_image(b"not-an-executable" * 10)

    def test_rejects_arm64_pe(self) -> None:
        buf = bytearray(512)
        buf[0:2] = b"MZ"
        struct.pack_into("<I", buf, 0x3C, 0x80)
        buf[0x80:0x84] = b"PE\x00\x00"
        struct.pack_into("<HH", buf, 0x84, 0xAA64, 1)  # IMAGE_FILE_MACHINE_ARM64
        with self.assertRaises(fixer.PatchError):
            fixer.parse_binary_image(bytes(buf))


class RealBinaryIntegrationTests(unittest.TestCase):
    def _find_original_or_live_binary(self) -> Optional[Path]:
        found = fixer.find_default_binary()
        if found is None:
            return None
        bak = found.with_name(found.name + fixer.BACKUP_SUFFIX)
        if bak.is_file():
            return bak
        return found

    def test_full_patch_verify_idempotency_and_restore_on_copy(self) -> None:
        src = self._find_original_or_live_binary()
        if src is None:
            self.skipTest("Antigravity language_server binary not installed on this host")

        orig_bytes = src.read_bytes()
        img = fixer.parse_binary_image(orig_bytes)
        pcln = fixer.parse_gopclntab(orig_bytes, img)
        status, _ = fixer.detect_status(orig_bytes, img, pcln)
        if status != "UNPATCHED":
            self.skipTest(f"Source binary is in state {status}, skipping unpatched-copy cycle test")

        with tempfile.TemporaryDirectory() as tmp:
            copy_bin = Path(tmp) / src.name.replace(fixer.BACKUP_SUFFIX, "")
            if not copy_bin.name.endswith(".exe") and os.name == "nt":
                copy_bin = Path(tmp) / "language_server.exe"
            copy_bin.write_bytes(orig_bytes)
            orig_sha = fixer.sha256_bytes(orig_bytes)

            # 1. Status -> UNPATCHED
            self.assertEqual(fixer.main(["status", str(copy_bin)]), 0)

            # 2. Patch copy
            self.assertEqual(fixer.main(["patch", str(copy_bin)]), 0)
            self.assertTrue(copy_bin.with_name(copy_bin.name + fixer.BACKUP_SUFFIX).is_file())
            self.assertTrue(copy_bin.with_name(copy_bin.name + fixer.META_SUFFIX).is_file())

            # 3. Verify passes
            self.assertEqual(fixer.main(["verify", str(copy_bin)]), 0)

            # 4. Idempotent second patch leaves SHA unchanged
            patched_sha = fixer.sha256_file(copy_bin)
            self.assertNotEqual(patched_sha, orig_sha)
            self.assertEqual(fixer.main(["patch", str(copy_bin)]), 0)
            self.assertEqual(fixer.sha256_file(copy_bin), patched_sha)

            # 5. Execute patched PE `--stamp` on Windows
            if os.name == "nt" and copy_bin.suffix.lower() == ".exe":
                stamp = subprocess.run(
                    [str(copy_bin), "--stamp"],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                self.assertEqual(stamp.returncode, 0, f"--stamp failed: {stamp.stderr}")

            # 6. Restore brings back exact original SHA-256
            self.assertEqual(fixer.main(["restore", str(copy_bin)]), 0)
            self.assertEqual(fixer.sha256_file(copy_bin), orig_sha)
            self.assertEqual(fixer.main(["status", str(copy_bin)]), 0)


if __name__ == "__main__":
    unittest.main()

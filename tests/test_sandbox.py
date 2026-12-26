"""Cross-platform contract & Windows live kernel boundary tests for trishula-win32-sandbox."""

from __future__ import annotations

import os
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from win32_sandbox_harness import Win32NativeSandbox, compute_sandbox_receipt, resolve_default_binary


class SandboxContractTests(unittest.TestCase):
    def test_deterministic_sha256_receipt(self) -> None:
        r1 = compute_sandbox_receipt(["python", "-V"], 0, "Python 3.12\n", "S-1-16-4096 (Low)", False, False)
        r2 = compute_sandbox_receipt(["python", "-V"], 0, "Python 3.12\n", "S-1-16-4096 (Low)", False, False)
        self.assertEqual(r1, r2)
        self.assertRegex(r1, r"^[0-9a-f]{64}$")

    def test_missing_binary_raises(self) -> None:
        with self.assertRaises(FileNotFoundError):
            Win32NativeSandbox(Path("nonexistent_trishula_sandbox_bin.exe"))

    def test_input_validation_guards(self) -> None:
        fake_bin = Path(tempfile.mktemp(suffix=".exe"))
        fake_bin.write_bytes(b"MZ")
        try:
            sbx = Win32NativeSandbox(fake_bin)
            with self.assertRaises(ValueError):
                sbx.run([])
            with self.assertRaises(ValueError):
                sbx.run(["   "])
            with self.assertRaises(ValueError):
                sbx.run(["echo", "ok"], timeout_ms=True)  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                sbx.run(["echo", "ok"], max_mem_mb=0)
            with self.assertRaises(ValueError):
                sbx.run(["echo", "ok"], cpu_pct=105)
        finally:
            fake_bin.unlink(missing_ok=True)

    @unittest.skipUnless(sys.platform == "win32" and resolve_default_binary().is_file(), "Live Win32 binary test")
    def test_win32_low_integrity_and_watchdog_contracts(self) -> None:
        sbx = Win32NativeSandbox()

        # 1. Positive execution inside Low-Integrity scratch dir
        ok = sbx.run([sys.executable, "-c", "open('ok.txt','w').write('1'); print('SBX_OK')"])
        self.assertEqual(ok.exit_code, 0)
        self.assertIn("SBX_OK", ok.stdout)
        self.assertIn("S-1-16-4096", ok.integrity)
        self.assertTrue(re.fullmatch(r"[0-9a-f]{64}", ok.sha256_receipt))

        # 2. Negative MIC Write-Up rejection against Medium-Integrity path
        med_dir = Path(tempfile.mkdtemp(prefix="med_guard_"))
        med_file = med_dir / "secret.txt"
        med_file.write_text("IMMUTABLE", encoding="utf-8")
        try:
            esc = str(med_file).replace("\\", "\\\\")
            neg = sbx.run(
                [
                    sys.executable,
                    "-c",
                    f"import sys\ntry:\n open('{esc}','w').write('X')\n sys.exit(0)\nexcept PermissionError:\n sys.exit(42)",
                ]
            )
            self.assertEqual(neg.exit_code, 42)
            self.assertEqual(med_file.read_text(encoding="utf-8"), "IMMUTABLE")
        finally:
            shutil.rmtree(med_dir, ignore_errors=True)

        # 3. Watchdog timeout termination (exit 124)
        to = sbx.run([sys.executable, "-c", "import time; time.sleep(5)"], timeout_ms=300)
        self.assertTrue(to.timed_out)
        self.assertEqual(to.exit_code, 124)


if __name__ == "__main__":
    unittest.main(verbosity=2)

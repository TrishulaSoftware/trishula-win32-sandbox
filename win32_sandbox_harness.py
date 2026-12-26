"""
win32_sandbox_harness.py — Python Orchestration & Contract Harness for Win32 Native Sandbox
===========================================================================================
Architect: Cliff Finneyfrock ("cliffy")

Wraps `trishula_native_sandbox.exe` (Win32 Job Object + Restricted Low-Integrity Token)
with explicit `sys.executable` binding (avoiding the Windows 0-byte system32 python shim),
disposable Low-Integrity directory lifecycle cleanup, and deterministic SHA-256 execution receipts.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Sequence

PACKAGE_DIR = Path(__file__).resolve().parent
DEFAULT_CANDIDATES = [
    Path(os.environ.get("TRISHULA_SANDBOX_BIN", "")) if os.environ.get("TRISHULA_SANDBOX_BIN") else None,
    PACKAGE_DIR / "trishula_native_sandbox.exe",
    PACKAGE_DIR.parent / "trishula_native_sandbox.exe",
    PACKAGE_DIR.parent / "bin" / "trishula_native_sandbox.exe",
]


def resolve_default_binary() -> Path:
    for cand in DEFAULT_CANDIDATES:
        if cand is not None and cand.is_file():
            return cand
    return PACKAGE_DIR.parent / "trishula_native_sandbox.exe"


@dataclasses.dataclass(frozen=True)
class SandboxResult:
    exit_code: int
    stdout: str
    stderr: str
    setup_us: float
    wall_ms: float
    peak_mem_bytes: int
    integrity: str
    timed_out: bool
    oom_killed: bool
    sha256_receipt: str


def compute_sandbox_receipt(
    cmd: Sequence[str],
    exit_code: int,
    stdout: str,
    integrity: str,
    timed_out: bool,
    oom_killed: bool,
) -> str:
    canonical_payload = json.dumps(
        {
            "cmd": list(cmd),
            "exit_code": int(exit_code),
            "stdout_sha256": hashlib.sha256(stdout.encode("utf-8")).hexdigest(),
            "integrity": str(integrity),
            "timed_out": bool(timed_out),
            "oom_killed": bool(oom_killed),
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical_payload).hexdigest()


class Win32NativeSandbox:
    def __init__(self, binary_path: Path | None = None) -> None:
        resolved = binary_path if binary_path is not None else resolve_default_binary()
        if not resolved.is_file():
            raise FileNotFoundError(f"Sandbox binary missing: {resolved}")
        self.binary_path = resolved

    def run(
        self,
        command: Sequence[str],
        *,
        timeout_ms: int = 5000,
        max_mem_mb: int = 128,
        cpu_pct: int = 50,
        max_procs: int = 8,
        low_integrity: bool = True,
        cwd: Path | None = None,
    ) -> SandboxResult:
        if not command or not all(isinstance(c, str) and c.strip() for c in command):
            raise ValueError("command must be a non-empty sequence of non-blank strings")
        if isinstance(timeout_ms, bool) or timeout_ms <= 0:
            raise ValueError("timeout_ms must be a positive integer")
        if isinstance(max_mem_mb, bool) or max_mem_mb <= 0:
            raise ValueError("max_mem_mb must be a positive integer")
        if isinstance(cpu_pct, bool) or not (1 <= cpu_pct <= 100):
            raise ValueError("cpu_pct must be between 1 and 100")
        if isinstance(max_procs, bool) or max_procs <= 0:
            raise ValueError("max_procs must be a positive integer")

        resolved_cmd = list(command)
        if resolved_cmd[0].lower() in {"python", "python3", "python.exe"}:
            resolved_cmd[0] = sys.executable

        scratch_root = Path(tempfile.mkdtemp(prefix="trishula_sbx_"))
        metrics_file = scratch_root / "_metrics.json"
        work_dir = cwd if cwd is not None else scratch_root

        try:
            args = [
                str(self.binary_path),
                "--timeout-ms", str(timeout_ms),
                "--max-mem-mb", str(max_mem_mb),
                "--cpu-pct", str(cpu_pct),
                "--max-procs", str(max_procs),
                "--allow-write-dir", str(scratch_root),
                "--cwd", str(work_dir),
                "--metrics-out", str(metrics_file),
            ]
            if low_integrity:
                args.append("--low-integrity")
            args.append("--")
            args.extend(resolved_cmd)

            proc = subprocess.run(  # nosec B603
                args,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            )

            metrics = {}
            if metrics_file.is_file():
                try:
                    metrics = json.loads(metrics_file.read_text(encoding="utf-8"))
                except json.JSONDecodeError:
                    metrics = {}

            timed_out = bool(metrics.get("timed_out", proc.returncode == 124))
            oom_killed = bool(metrics.get("oom_killed", proc.returncode == 137))
            integrity = str(metrics.get("integrity", "unknown"))
            receipt = compute_sandbox_receipt(
                resolved_cmd,
                proc.returncode,
                proc.stdout,
                integrity,
                timed_out,
                oom_killed,
            )

            return SandboxResult(
                exit_code=proc.returncode,
                stdout=proc.stdout,
                stderr=proc.stderr,
                setup_us=float(metrics.get("setup_us", 0.0)),
                wall_ms=float(metrics.get("wall_ms", 0.0)),
                peak_mem_bytes=int(metrics.get("peak_mem_bytes", 0)),
                integrity=integrity,
                timed_out=timed_out,
                oom_killed=oom_killed,
                sha256_receipt=receipt,
            )
        finally:
            shutil.rmtree(scratch_root, ignore_errors=True)


def main() -> int:
    if "--help" in sys.argv or "-h" in sys.argv:
        print("Usage: win32-sandbox-harness [--version | <command...>]")
        return 0
    if "--version" in sys.argv:
        print("trishula-win32-sandbox 1.0.0")
        return 0
    sbx = Win32NativeSandbox()
    cmd = sys.argv[1:] if len(sys.argv) > 1 else [sys.executable, "-c", "import os; print(os.getpid())"]
    res = sbx.run(cmd)
    print(json.dumps(dataclasses.asdict(res), indent=2))
    return res.exit_code


if __name__ == "__main__":
    raise SystemExit(main())

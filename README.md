# Trishula Win32 Native Sandbox

**Sub-millisecond OS-native process isolation for autonomous coding agents on Windows using Win32 Job Objects, Restricted Primary Tokens, and Mandatory Integrity Control (`S-1-16-4096`).**

[![CI Verify](https://github.com/TrishulaSoftware/trishula-win32-sandbox/actions/workflows/ci-verify.yml/badge.svg)](https://github.com/TrishulaSoftware/trishula-win32-sandbox/actions/workflows/ci-verify.yml)
[![Cross-OS Matrix](https://github.com/TrishulaSoftware/trishula-win32-sandbox/actions/workflows/cross-os-matrix.yml/badge.svg)](https://github.com/TrishulaSoftware/trishula-win32-sandbox/actions/workflows/cross-os-matrix.yml)
[![CodeQL](https://github.com/TrishulaSoftware/trishula-win32-sandbox/actions/workflows/codeql.yml/badge.svg)](https://github.com/TrishulaSoftware/trishula-win32-sandbox/actions/workflows/codeql.yml)
[![Bandit SAST](https://github.com/TrishulaSoftware/trishula-win32-sandbox/actions/workflows/bandit-sast.yml/badge.svg)](https://github.com/TrishulaSoftware/trishula-win32-sandbox/actions/workflows/bandit-sast.yml)
[![Docker GHCR](https://github.com/TrishulaSoftware/trishula-win32-sandbox/actions/workflows/docker-ghcr.yml/badge.svg)](https://github.com/TrishulaSoftware/trishula-win32-sandbox/actions/workflows/docker-ghcr.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)


---

## Why This Exists

Autonomous AI coding agents typically run at one of two extremes:
1. **Unprotected raw shell execution** with full Medium/High user integrity and write access to credentials, SSH keys, and host configurations.
2. **Heavy containerization (Docker Desktop / VMs)** carrying 2–8 second startup latency and gigabytes of background RAM overhead.

`trishula-win32-sandbox` enforces kernel-level isolation directly through Windows NT primitives in **~6 ms** with **zero external runtime dependencies**:

- **Win32 Job Object Containment (`CreateJobObjectA`)**:
  - `JOB_OBJECT_LIMIT_PROCESS_MEMORY` & `JOB_OBJECT_LIMIT_JOB_MEMORY` hard memory ceilings (`exit 137` on breach).
  - `JOB_OBJECT_LIMIT_ACTIVE_PROCESS` fork-bomb protection.
  - `JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP` hard CPU rate throttling.
  - `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` guaranteeing zero orphaned child trees.
  - Full `JOBOBJECT_BASIC_UI_RESTRICTIONS` blocking clipboard snooping, desktop switching, and global atom injection.
- **Restricted Low-Integrity Primary Token (`S-1-16-4096`)**:
  - Strips privileges via `CreateRestrictedToken(..., DISABLE_MAX_PRIVILEGE, ...)` / `AdjustTokenPrivileges`.
  - Lowers `TokenIntegrityLevel` to **Low Mandatory Integrity (`S-1-16-4096`)**, causing the NT Kernel Reference Monitor (`SeAccessCheck`) to block any write-up to Medium/High-integrity files, registry keys, or peer processes (`ERROR_ACCESS_DENIED`).
  - Tags only an explicit disposable scratch directory (`--allow-write-dir`) with `S:(ML;OICI;NW;;;LW)`.
- **Deterministic SHA-256 Receipts**:
  - High-resolution QPC telemetry (`setup_us`, `wall_ms`, `peak_mem_bytes`) paired with canonical SHA-256 execution receipts.

---

## Quick Start

### Build Native Supervisor (`zig cc`, MinGW, or MSVC)

```powershell
zig cc -O3 -Wall -Wextra -Werror src/trishula_native_sandbox.c -ladvapi32 -o trishula_native_sandbox.exe
```

### Run via CLI

```powershell
./trishula_native_sandbox.exe --timeout-ms 5000 --max-mem-mb 128 --cpu-pct 50 --max-procs 8 --low-integrity --allow-write-dir ./scratch --json-metrics -- python -c "print('isolated')"
```

### Run via Python Harness

```python
import sys
from win32_sandbox_harness import Win32NativeSandbox

sbx = Win32NativeSandbox()
result = sbx.run(
    [sys.executable, "-c", "print('Hello from S-1-16-4096 Low Integrity')"],
    timeout_ms=3000,
    max_mem_mb=64,
    low_integrity=True,
)
print(result.integrity, result.setup_us, result.sha256_receipt)
```

---

## Architect

**Cliff Finneyfrock** — MIT License

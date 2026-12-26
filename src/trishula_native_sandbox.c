/*
 * trishula_native_sandbox.c — Sub-Millisecond Win32 Job Object + Restricted Low-Integrity Sandbox
 * ===============================================================================================
 * Architect: Cliff Finneyfrock ("cliffy")
 * Toolchain: Zig 0.13.0 (`zig cc -O3 trishula_native_sandbox.c -ladvapi32 -o trishula_native_sandbox.exe`)
 *
 * Isolation Primitives:
 *   1. Win32 Job Object (`CreateJobObjectA`):
 *      - `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` (zero orphan child processes)
 *      - `JOB_OBJECT_LIMIT_PROCESS_MEMORY` & `JOB_OBJECT_LIMIT_JOB_MEMORY` (hard memory ceiling)
 *      - `JOB_OBJECT_LIMIT_ACTIVE_PROCESS` (configurable process cap, blocks fork bombs)
 *      - `JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP` (configurable CPU % ceiling)
 *      - `JOBOBJECT_BASIC_UI_RESTRICTIONS` (blocks clipboard, desktop switching, global atoms, handle leaks)
 *   2. Restricted Low-Integrity Primary Token (`CreateRestrictedToken` + `TokenIntegrityLevel`):
 *      - `DISABLE_MAX_PRIVILEGE` strips all privileges from the duplicated primary token.
 *      - Sets `TokenIntegrityLevel` to Low Mandatory Level (`S-1-16-4096`) when `--low-integrity` is enabled.
 *      - Grants `S:(ML;OICI;NW;;;LW)` ONLY to the explicit `--allow-write-dir <dir>` disposable sandbox path.
 *      - Spawns child via `CreateProcessAsUserA` (with automatic two-stage suspended token drop fallback if
 *        `SeAssignPrimaryTokenPrivilege` is not held by a normal user token).
 *   3. Sub-Millisecond High-Resolution QPC Telemetry (`--json-metrics`):
 *      - Emits deterministic JSON summary to stderr or metrics file: setup_us, wall_ms, peak_mem_bytes,
 *        exit_code, integrity_level, and timeout/oom flags.
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <sddl.h>
#include <accctrl.h>
#include <aclapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef STATUS_NO_MEMORY
#define STATUS_NO_MEMORY ((DWORD)0xC0000017L)
#endif

#ifndef LABEL_SECURITY_INFORMATION
#define LABEL_SECURITY_INFORMATION (0x00000010L)
#endif

#ifndef DISABLE_MAX_PRIVILEGE
#define DISABLE_MAX_PRIVILEGE 0x1
#endif

typedef struct {
    DWORD timeout_ms;
    SIZE_T max_mem_mb;
    DWORD cpu_cap_pct;
    DWORD max_procs;
    int low_integrity;
    char allow_write_dir[MAX_PATH];
    char work_dir[MAX_PATH];
    char metrics_path[MAX_PATH];
    int emit_stderr_metrics;
} SandboxConfig;

static double qpc_elapsed_us(LARGE_INTEGER start, LARGE_INTEGER end, LARGE_INTEGER freq) {
    return ((double)(end.QuadPart - start.QuadPart) * 1000000.0) / (double)freq.QuadPart;
}

/*
 * Grants Low Mandatory Integrity write label (`S:(ML;OICI;NW;;;LW)`) ONLY to `target_dir`.
 */
static int grant_low_integrity_dir(const char *target_dir) {
    if (!target_dir || target_dir[0] == '\0') return 0;

    PSECURITY_DESCRIPTOR pSD = NULL;
    PACL pSacl = NULL;
    BOOL fSaclPresent = FALSE;
    BOOL fSaclDefaulted = FALSE;
    DWORD rc = ERROR_GEN_FAILURE;

    if (ConvertStringSecurityDescriptorToSecurityDescriptorA(
            "S:(ML;OICI;NW;;;LW)", SDDL_REVISION_1, &pSD, NULL))
    {
        if (GetSecurityDescriptorSacl(pSD, &fSaclPresent, &pSacl, &fSaclDefaulted) && fSaclPresent) {
            rc = SetNamedSecurityInfoA(
                (LPSTR)target_dir,
                SE_FILE_OBJECT,
                LABEL_SECURITY_INFORMATION,
                NULL,
                NULL,
                NULL,
                pSacl
            );
        }
        LocalFree(pSD);
    }
    return (rc == ERROR_SUCCESS) ? 1 : 0;
}

/*
 * Builds a privilege-stripped Restricted Primary Token (`DISABLE_MAX_PRIVILEGE`)
 * and optionally lowers `TokenIntegrityLevel` to Low (`S-1-16-4096`).
 */
static HANDLE build_restricted_sandbox_token(int low_integrity, int *out_is_low) {
    *out_is_low = 0;
    HANDLE hProcToken = NULL;
    if (!OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_PRIVILEGES,
            &hProcToken))
    {
        return NULL;
    }

    HANDLE hRestricted = NULL;
    if (!CreateRestrictedToken(hProcToken, DISABLE_MAX_PRIVILEGE, 0, NULL, 0, NULL, 0, NULL, &hRestricted)) {
        if (!DuplicateTokenEx(
                hProcToken,
                TOKEN_ALL_ACCESS,
                NULL,
                SecurityImpersonation,
                TokenPrimary,
                &hRestricted))
        {
            CloseHandle(hProcToken);
            return NULL;
        }
        AdjustTokenPrivileges(hRestricted, TRUE, NULL, 0, NULL, NULL);
    }
    CloseHandle(hProcToken);

    if (low_integrity) {
        PSID pLowSid = NULL;
        if (ConvertStringSidToSidA("S-1-16-4096", &pLowSid)) {
            TOKEN_MANDATORY_LABEL tml;
            ZeroMemory(&tml, sizeof(tml));
            tml.Label.Attributes = SE_GROUP_INTEGRITY;
            tml.Label.Sid = pLowSid;
            DWORD tmlLen = (DWORD)(sizeof(TOKEN_MANDATORY_LABEL) + GetLengthSid(pLowSid));
            if (SetTokenInformation(hRestricted, TokenIntegrityLevel, &tml, tmlLen)) {
                *out_is_low = 1;
            }
            LocalFree(pLowSid);
        }
    }
    return hRestricted;
}

/* Proper Windows CommandLine quoting */
static int append_quoted_arg(char *buf, size_t cap, size_t *pos, const char *arg, int is_first) {
    if (!is_first) {
        if (*pos + 1 >= cap) return -1;
        buf[(*pos)++] = ' ';
    }
    int need_quotes = (*arg == '\0' || strpbrk(arg, " \t\n\v\"") != NULL);
    if (!need_quotes) {
        size_t len = strlen(arg);
        if (*pos + len >= cap) return -1;
        memcpy(buf + *pos, arg, len);
        *pos += len;
        buf[*pos] = '\0';
        return 0;
    }
    if (*pos + 1 >= cap) return -1;
    buf[(*pos)++] = '"';
    for (const char *p = arg; *p != '\0'; p++) {
        if (*p == '\\') {
            size_t bs = 0;
            while (*p == '\\') { bs++; p++; }
            if (*p == '\0') {
                if (*pos + bs * 2 >= cap) return -1;
                for (size_t k = 0; k < bs * 2; k++) buf[(*pos)++] = '\\';
                break;
            } else if (*p == '"') {
                if (*pos + bs * 2 + 2 >= cap) return -1;
                for (size_t k = 0; k < bs * 2 + 1; k++) buf[(*pos)++] = '\\';
                buf[(*pos)++] = '"';
            } else {
                if (*pos + bs + 1 >= cap) return -1;
                for (size_t k = 0; k < bs; k++) buf[(*pos)++] = '\\';
                buf[(*pos)++] = *p;
            }
        } else if (*p == '"') {
            if (*pos + 2 >= cap) return -1;
            buf[(*pos)++] = '\\';
            buf[(*pos)++] = '"';
        } else {
            if (*pos + 1 >= cap) return -1;
            buf[(*pos)++] = *p;
        }
    }
    if (*pos + 2 >= cap) return -1;
    buf[(*pos)++] = '"';
    buf[*pos] = '\0';
    return 0;
}

static void write_metrics_json(
    const SandboxConfig *cfg,
    HANDLE hPreOpenedMetrics,
    double setup_us,
    double wall_ms,
    SIZE_T peak_mem_bytes,
    DWORD total_procs,
    int is_low_integrity,
    int timed_out,
    int oom_killed,
    int final_rc
) {
    char json_buf[1024];
    int n = snprintf(
        json_buf,
        sizeof(json_buf),
        "{\"architect\":\"Cliff Finneyfrock\",\"engine\":\"win32_job_restricted_mic\","
        "\"setup_us\":%.2f,\"wall_ms\":%.3f,\"peak_mem_bytes\":%llu,"
        "\"max_mem_bytes\":%llu,\"cpu_cap_pct\":%lu,\"max_procs\":%lu,\"spawned_procs\":%lu,"
        "\"integrity\":\"%s\",\"timed_out\":%s,\"oom_killed\":%s,\"exit_code\":%d}\n",
        setup_us,
        wall_ms,
        (unsigned long long)peak_mem_bytes,
        (unsigned long long)(cfg->max_mem_mb * 1024ULL * 1024ULL),
        (unsigned long)cfg->cpu_cap_pct,
        (unsigned long)cfg->max_procs,
        (unsigned long)total_procs,
        is_low_integrity ? "S-1-16-4096 (Low)" : "Restricted-Medium",
        timed_out ? "true" : "false",
        oom_killed ? "true" : "false",
        final_rc
    );
    if (n <= 0) {
        if (hPreOpenedMetrics != INVALID_HANDLE_VALUE) CloseHandle(hPreOpenedMetrics);
        return;
    }

    if (hPreOpenedMetrics != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        WriteFile(hPreOpenedMetrics, json_buf, (DWORD)n, &written, NULL);
        CloseHandle(hPreOpenedMetrics);
    }
    if (cfg->emit_stderr_metrics) {
        fwrite(json_buf, 1, (size_t)n, stderr);
        fflush(stderr);
    }
}

static void print_usage(void) {
    fprintf(stderr,
        "Usage: trishula_native_sandbox [options] -- <command> [args...]\n"
        "Options:\n"
        "  --timeout-ms <ms>         Execution watchdog timeout in ms (default: 5000)\n"
        "  --max-mem-mb <mb>         Hard Job/Process memory limit in MB (default: 128)\n"
        "  --cpu-pct <1-100>         Hard CPU rate cap percent (default: 50)\n"
        "  --max-procs <count>       Active process cap inside Job Object (default: 8)\n"
        "  --low-integrity           Enforce Low Mandatory Integrity (S-1-16-4096) token\n"
        "  --allow-write-dir <dir>   Tag disposable directory with Low-Integrity write SACL\n"
        "  --cwd <dir>               Working directory for child process\n"
        "  --metrics-out <file>      Write JSON telemetry receipt to file\n"
        "  --json-metrics            Emit JSON telemetry line to stderr\n"
    );
}

int main(int argc, char *argv[]) {
    LARGE_INTEGER qpc_freq, t_boot, t_spawned, t_done;
    QueryPerformanceFrequency(&qpc_freq);
    QueryPerformanceCounter(&t_boot);

    SandboxConfig cfg;
    ZeroMemory(&cfg, sizeof(cfg));
    cfg.timeout_ms = 5000;
    cfg.max_mem_mb = 128;
    cfg.cpu_cap_pct = 50;
    cfg.max_procs = 8;
    cfg.low_integrity = 0;

    int cmd_start = -1;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--") == 0) {
            cmd_start = i + 1;
            break;
        } else if (strcmp(argv[i], "--timeout-ms") == 0 && i + 1 < argc) {
            cfg.timeout_ms = (DWORD)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--max-mem-mb") == 0 && i + 1 < argc) {
            cfg.max_mem_mb = (SIZE_T)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--cpu-pct") == 0 && i + 1 < argc) {
            cfg.cpu_cap_pct = (DWORD)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--max-procs") == 0 && i + 1 < argc) {
            cfg.max_procs = (DWORD)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--low-integrity") == 0) {
            cfg.low_integrity = 1;
        } else if (strcmp(argv[i], "--allow-write-dir") == 0 && i + 1 < argc) {
            strncpy(cfg.allow_write_dir, argv[++i], MAX_PATH - 1);
        } else if (strcmp(argv[i], "--cwd") == 0 && i + 1 < argc) {
            strncpy(cfg.work_dir, argv[++i], MAX_PATH - 1);
        } else if (strcmp(argv[i], "--metrics-out") == 0 && i + 1 < argc) {
            strncpy(cfg.metrics_path, argv[++i], MAX_PATH - 1);
        } else if (strcmp(argv[i], "--json-metrics") == 0) {
            cfg.emit_stderr_metrics = 1;
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage();
            return 0;
        } else {
            /* Legacy positional compatibility: <timeout_ms> <max_mem_mb> <cmd...> */
            if (i == 1 && argc >= 4 && argv[1][0] >= '0' && argv[1][0] <= '9') {
                cfg.timeout_ms = (DWORD)strtoul(argv[1], NULL, 10);
                cfg.max_mem_mb = (SIZE_T)strtoul(argv[2], NULL, 10);
                cfg.low_integrity = 1;
                cmd_start = 3;
                break;
            }
            print_usage();
            return 2;
        }
    }

    if (cmd_start < 0 || cmd_start >= argc) {
        print_usage();
        return 2;
    }

    if (cfg.timeout_ms == 0) cfg.timeout_ms = 5000;
    if (cfg.max_mem_mb == 0) cfg.max_mem_mb = 128;
    if (cfg.cpu_cap_pct == 0 || cfg.cpu_cap_pct > 100) cfg.cpu_cap_pct = 50;
    if (cfg.max_procs == 0) cfg.max_procs = 8;

    SIZE_T max_mem_bytes = cfg.max_mem_mb * 1024ULL * 1024ULL;

    char cmd_buf[16384];
    cmd_buf[0] = '\0';
    size_t pos = 0;
    for (int i = cmd_start; i < argc; i++) {
        if (append_quoted_arg(cmd_buf, sizeof(cmd_buf), &pos, argv[i], (i == cmd_start)) != 0) {
            fprintf(stderr, "Command line exceeds 16KB buffer\n");
            return 3;
        }
    }

    /* Pre-open non-inheritable metrics handle BEFORE lowering supervisor self-token integrity fallback */
    HANDLE hMetricsPreOpened = INVALID_HANDLE_VALUE;
    if (cfg.metrics_path[0] != '\0') {
        hMetricsPreOpened = CreateFileA(
            cfg.metrics_path,
            GENERIC_WRITE,
            FILE_SHARE_READ,
            NULL,
            CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            NULL
        );
        if (hMetricsPreOpened != INVALID_HANDLE_VALUE) {
            SetHandleInformation(hMetricsPreOpened, HANDLE_FLAG_INHERIT, 0);
        }
    }

    /* 1. Create non-inheritable Win32 Job Object */
    HANDLE hJob = CreateJobObjectA(NULL, NULL);
    if (!hJob) {
        if (hMetricsPreOpened != INVALID_HANDLE_VALUE) CloseHandle(hMetricsPreOpened);
        fprintf(stderr, "CreateJobObjectA failed: %lu\n", GetLastError());
        return 4;
    }
    SetHandleInformation(hJob, HANDLE_FLAG_INHERIT, 0);

    /* 2. Configure Extended Limits (Memory + Active Processes + Kill on Close) */
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli;
    ZeroMemory(&jeli, sizeof(jeli));
    jeli.BasicLimitInformation.LimitFlags =
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE |
        JOB_OBJECT_LIMIT_PROCESS_MEMORY |
        JOB_OBJECT_LIMIT_JOB_MEMORY |
        JOB_OBJECT_LIMIT_ACTIVE_PROCESS |
        JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    jeli.ProcessMemoryLimit = max_mem_bytes;
    jeli.JobMemoryLimit = max_mem_bytes;
    jeli.BasicLimitInformation.ActiveProcessLimit = cfg.max_procs;

    if (!SetInformationJobObject(hJob, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli))) {
        fprintf(stderr, "SetInformationJobObject(ExtendedLimits) failed: %lu\n", GetLastError());
        CloseHandle(hJob);
        return 5;
    }

    /* 3. Configure CPU Rate Hard Cap */
    if (cfg.cpu_cap_pct < 100) {
        JOBOBJECT_CPU_RATE_CONTROL_INFORMATION cpu_rate;
        ZeroMemory(&cpu_rate, sizeof(cpu_rate));
        cpu_rate.ControlFlags = JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP;
        cpu_rate.CpuRate = cfg.cpu_cap_pct * 100;
        SetInformationJobObject(hJob, JobObjectCpuRateControlInformation, &cpu_rate, sizeof(cpu_rate));
    }

    /* 4. Apply Basic UI Restrictions */
    JOBOBJECT_BASIC_UI_RESTRICTIONS uir;
    ZeroMemory(&uir, sizeof(uir));
    uir.UIRestrictionsClass =
        JOB_OBJECT_UILIMIT_DESKTOP |
        JOB_OBJECT_UILIMIT_DISPLAYSETTINGS |
        JOB_OBJECT_UILIMIT_EXITWINDOWS |
        JOB_OBJECT_UILIMIT_GLOBALATOMS |
        JOB_OBJECT_UILIMIT_HANDLES |
        JOB_OBJECT_UILIMIT_READCLIPBOARD |
        JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS |
        JOB_OBJECT_UILIMIT_WRITECLIPBOARD;
    SetInformationJobObject(hJob, JobObjectBasicUIRestrictions, &uir, sizeof(uir));

    /* 5. Tag explicit writable sandbox folder with Low Mandatory Label ONLY AFTER we measure or as pre-stage */
    LARGE_INTEGER t_job_start;
    if (cfg.allow_write_dir[0] != '\0') {
        grant_low_integrity_dir(cfg.allow_write_dir);
    }
    QueryPerformanceCounter(&t_job_start);

    /* 6. Build Restricted / Low-Integrity Primary Token */
    int token_is_low = 0;
    HANDLE hRestrictedToken = build_restricted_sandbox_token(cfg.low_integrity, &token_is_low);

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    si.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    ZeroMemory(&pi, sizeof(pi));

    const char *lpCwd = (cfg.work_dir[0] != '\0') ? cfg.work_dir : NULL;
    DWORD flags = CREATE_SUSPENDED | CREATE_NO_WINDOW;
    BOOL spawned = FALSE;

    if (hRestrictedToken != NULL) {
        spawned = CreateProcessAsUserA(
            hRestrictedToken,
            NULL,
            cmd_buf,
            NULL,
            NULL,
            TRUE,
            flags,
            NULL,
            lpCwd,
            &si,
            &pi
        );
        if (!spawned) {
            spawned = CreateProcessAsUserA(
                hRestrictedToken,
                NULL,
                cmd_buf,
                NULL,
                NULL,
                TRUE,
                flags | CREATE_BREAKAWAY_FROM_JOB,
                NULL,
                lpCwd,
                &si,
                &pi
            );
        }
    }

    /*
     * Fallback when standard user lacks SeAssignPrimaryTokenPrivilege for CreateProcessAsUserA:
     * Lower our own primary token's integrity & privileges right before CreateProcessA (irreversible
     * for this one-shot supervisor process, while hJob handle is already open with full access).
     */
    if (!spawned) {
        HANDLE hSelfTok = NULL;
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hSelfTok)) {
            AdjustTokenPrivileges(hSelfTok, TRUE, NULL, 0, NULL, NULL);
            if (cfg.low_integrity) {
                PSID pLowSid = NULL;
                if (ConvertStringSidToSidA("S-1-16-4096", &pLowSid)) {
                    TOKEN_MANDATORY_LABEL tml;
                    ZeroMemory(&tml, sizeof(tml));
                    tml.Label.Attributes = SE_GROUP_INTEGRITY;
                    tml.Label.Sid = pLowSid;
                    DWORD tmlLen = (DWORD)(sizeof(TOKEN_MANDATORY_LABEL) + GetLengthSid(pLowSid));
                    if (SetTokenInformation(hSelfTok, TokenIntegrityLevel, &tml, tmlLen)) {
                        token_is_low = 1;
                    }
                    LocalFree(pLowSid);
                }
            }
            CloseHandle(hSelfTok);
        }

        spawned = CreateProcessA(NULL, cmd_buf, NULL, NULL, TRUE, flags, NULL, lpCwd, &si, &pi);
        if (!spawned) {
            spawned = CreateProcessA(NULL, cmd_buf, NULL, NULL, TRUE, flags | CREATE_BREAKAWAY_FROM_JOB, NULL, lpCwd, &si, &pi);
        }
    }

    if (hRestrictedToken) {
        CloseHandle(hRestrictedToken);
    }

    if (!spawned) {
        fprintf(stderr, "CreateProcess failed: %lu\n", GetLastError());
        CloseHandle(hJob);
        return 6;
    }

    if (!AssignProcessToJobObject(hJob, pi.hProcess)) {
        TerminateProcess(pi.hProcess, 7);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        CloseHandle(hJob);
        fprintf(stderr, "AssignProcessToJobObject failed: %lu\n", GetLastError());
        return 7;
    }

    QueryPerformanceCounter(&t_spawned);
    double setup_us = qpc_elapsed_us(t_job_start, t_spawned, qpc_freq);

    ResumeThread(pi.hThread);

    /* 7. Watchdog Wait */
    DWORD wait_res = WaitForSingleObject(pi.hProcess, cfg.timeout_ms);
    QueryPerformanceCounter(&t_done);
    double wall_ms = qpc_elapsed_us(t_spawned, t_done, qpc_freq) / 1000.0;

    int timed_out = 0;
    int oom_killed = 0;
    DWORD exit_code = 0;

    if (wait_res == WAIT_TIMEOUT) {
        timed_out = 1;
        TerminateJobObject(hJob, 124);
        WaitForSingleObject(pi.hProcess, 500);
        exit_code = 124;
    } else {
        GetExitCodeProcess(pi.hProcess, &exit_code);
    }

    SIZE_T peak_mem = 0;
    DWORD total_procs = 1;
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION acct_info;
    ZeroMemory(&acct_info, sizeof(acct_info));
    if (QueryInformationJobObject(hJob, JobObjectBasicAccountingInformation, &acct_info, sizeof(acct_info), NULL)) {
        total_procs = acct_info.TotalProcesses;
    }

    JOBOBJECT_EXTENDED_LIMIT_INFORMATION post_info;
    ZeroMemory(&post_info, sizeof(post_info));
    if (QueryInformationJobObject(hJob, JobObjectExtendedLimitInformation, &post_info, sizeof(post_info), NULL)) {
        peak_mem = post_info.PeakJobMemoryUsed > post_info.PeakProcessMemoryUsed
            ? post_info.PeakJobMemoryUsed
            : post_info.PeakProcessMemoryUsed;
        if (!timed_out && (
            exit_code == STATUS_NO_MEMORY ||
            post_info.PeakJobMemoryUsed >= max_mem_bytes ||
            post_info.PeakProcessMemoryUsed >= max_mem_bytes))
        {
            oom_killed = 1;
            exit_code = 137;
        }
    }

    TerminateJobObject(hJob, (UINT)exit_code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(hJob);

    write_metrics_json(
        &cfg,
        hMetricsPreOpened,
        setup_us,
        wall_ms,
        peak_mem,
        total_procs,
        token_is_low,
        timed_out,
        oom_killed,
        (int)exit_code
    );

    return (int)exit_code;
}

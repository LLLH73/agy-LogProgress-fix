# agy-LogProgress-fix

[中文文档](README.md)

A temporary, symbol-driven binary hotfix for Google Antigravity's `language_server` **O(T²) `LogProgress` excessive disk write amplification ("SSD killer") bug**.

> **Support Status**: Verified on **Windows x86_64 (Antigravity v2.40.0)** via disassembly analysis, native x86_64 stub execution tests, and full binary round-trip verification. Linux / macOS (x86_64) support is implemented via generic Go `.gopclntab` & ELF/Mach-O parsers and is **experimental**. ARM64 is not supported yet.

---

## Root Cause

Two interacting defects in Antigravity's `language_server` binary cause quadratic disk writes (`O(T²)`) during background shell commands:

1. **`(*taskImpl).LogProgress(ctx, content string, overwrite bool)`**:
   Even though `fs.Path.AppendFile` (`os.OpenFile(..., O_WRONLY|O_CREATE|O_APPEND, ...)`) already exists in the binary with the exact same signature, `LogProgress(..., overwrite=false)` calls `fs.Path.ReadFile`, appends in memory, and calls `fs.Path.WriteFile` to rewrite the whole `task-*.log`.
2. **`(*runningCommand).waitInBackground.func1`**:
   Called on a 1-second ticker (`time.NewTicker(1s)`). Whenever output changes, it reads the entire accumulated command buffer, runs `goutils.ToValidUTF8StringWithReplacement`, and unconditionally calls `LogProgress(ctx, sanitized, overwrite=true)`.

As a result, every second of output rewrites the entire `task-*.log` from byte 0. On an unpatched local v2.40.0 binary with a 97.9 KB task log, adding **72 bytes** across 6 seconds triggered **2,124.73 KB** of `language_server.exe` writes (~30,000x write amplification).

---

## How the Patch Works

`agy_logprogress_fix.py` uses **only the Python 3 standard library** and resolves all target functions and offsets dynamically from the Go 1.20+ `.gopclntab` symbol table (zero hardcoded addresses):

1. **Fixes `(*taskImpl).LogProgress` append mode**:
   Routes `overwrite=false` directly to `fs.Path.AppendFile` (`O_APPEND`) while keeping `overwrite=true` on `fs.Path.WriteFile`, reusing the original frame, register ABI, and Go GC StackMap return PC.
2. **Adds delta-append detection to `(*runningCommand).waitInBackground.func1`**:
   Injects a compact, call-free x86_64 stub into `.text` padding outside Go's function table:
   - When `newOutput` extends `lastLoggedOutput` with an unchanged prefix and does not split a multi-byte UTF-8 rune, only the **new delta suffix** is passed to `ToValidUTF8StringWithReplacement` and written with `overwrite=false` (`O_APPEND`).
   - On first write, truncation/shrink, mutated prefix (e.g. `\r` progress bars), or split UTF-8 rune boundaries, it transparently falls back to `overwrite=true` full overwrite.
3. **Complexity reduction**: Turns **O(T²)** disk writes into **O(T)** linear appends.

---

## Installation & Usage

### Requirements
- Python **3.8+** (standard library only, no third-party dependencies)
- x86_64 Google Antigravity installation

### Install via an AI Agent (Recommended)

If you use an AI agent with terminal access (**Antigravity, Claude Code, Codex, Cursor**, etc.), you can paste one of the prompts below directly to let the agent inspect, back up, patch, and verify everything automatically.

**Install prompt:**

```text
Please install the patch from https://github.com/LLLH73/agy-LogProgress-fix to fix Google Antigravity's LogProgress excessive disk write bug on this machine. Follow these steps strictly:
1. Clone the repository into a working/temp directory: `git clone https://github.com/LLLH73/agy-LogProgress-fix.git`
2. Inside the repo directory, run `python agy_logprogress_fix.py status` and `python agy_logprogress_fix.py patch --dry-run` (read-only) to check that this host is x86_64, locate the `language_server` binary, and confirm its status is `UNPATCHED`. If it is already `PATCHED`, report that and stop; if unsupported or non-x86_64, report the reason and stop.
3. Apply the patch (DO NOT kill or terminate the running `language_server` or `Antigravity` process; on Windows the script safely replaces the active binary via NTFS rename):
   - Windows / Linux: `python agy_logprogress_fix.py patch`
   - macOS: `chmod +x install.sh && ./install.sh patch` (also runs ad-hoc `codesign -f -s -`)
4. Verify the patched binary with `python agy_logprogress_fix.py verify` and `<target_binary> --stamp`.
5. Report the original & patched SHA-256 hashes, the backup path (`.agy-fix.bak`), and remind me to manually restart Antigravity so the patched binary takes effect.
```

**Restore prompt:**

```text
Please uninstall the agy-LogProgress-fix patch and restore the original Google Antigravity `language_server` binary. Run `python agy_logprogress_fix.py restore` from the `agy-LogProgress-fix` repo directory (do NOT kill the running `language_server` or `Antigravity` process), verify `python agy_logprogress_fix.py status` reports `UNPATCHED`, and remind me to restart Antigravity.
```

> **Why does the prompt forbid killing `language_server`?**
> When you run this prompt inside Antigravity itself, your active chat session runs inside `language_server`. Terminating it mid-command would kill your agent session. On Windows, the patcher safely renames the locked executable to `.agy-fix.old` and swaps in the patched file, so you only need to restart Antigravity once after the agent finishes.

### Windows

```powershell
git clone https://github.com/LLLH73/agy-LogProgress-fix.git
cd agy-LogProgress-fix

# Inspect current status (read-only)
python .\agy_logprogress_fix.py status

# Dry-run check
.\install.ps1 -DryRun

# Apply patch (automatically saves backup as language_server.exe.agy-fix.bak)
.\install.ps1
```

> **Note**: If Antigravity is running during patching, Windows renames the active executable to `language_server.exe.agy-fix.old` and places the patched binary in its stead. **Fully restart Antigravity** for the patched `language_server.exe` to take effect.

If PowerShell script execution is restricted, run Python directly:

```powershell
python .\agy_logprogress_fix.py patch
```

### Linux / macOS (x86_64, experimental)

```bash
git clone https://github.com/LLLH73/agy-LogProgress-fix.git
cd agy-LogProgress-fix
chmod +x install.sh
./install.sh status
./install.sh patch
```

On macOS, `install.sh` automatically runs `codesign -f -s -` after patching.

### CLI Subcommands

```bash
python agy_logprogress_fix.py status  [binary_path] [--json]
python agy_logprogress_fix.py verify  [binary_path]
python agy_logprogress_fix.py patch   [binary_path] [--dry-run]
python agy_logprogress_fix.py restore [binary_path] [--dry-run]
```

---

## Uninstall / Restore

A backup (`<binary>.agy-fix.bak`) and SHA-256 metadata (`<binary>.agy-fix.json`) are created before patching. Restore the exact original binary anytime:

```powershell
# Windows
.\uninstall.ps1
# Or cross-platform
python .\agy_logprogress_fix.py restore
```

Restart Antigravity after restoring.

---

## Verification & Testing

```bash
python -m unittest discover -s tests -v
```

The test suite runs:
1. **Native x86_64 stub execution tests** (`tests/test_stub_exec.c`): compiles and runs the assembled cave machine code on real hardware across empty writes, ASCII appends, multi-byte UTF-8 appends, split UTF-8 rune fallback, shrinking output, prefix mutation, and 8-byte boundary lengths up to 100,003 bytes.
2. **Full binary copy round-trip tests** (`tests/test_patcher.py`): patches a temporary copy of `language_server`, verifies invariants, checks idempotency, runs `language_server.exe --stamp`, and confirms `restore` recovers the exact original SHA-256.

---

## Limitations & Disclaimer

- This patch specifically addresses the `LogProgress` / `task-*.log` quadratic rewrite bug; other I/O sources (such as SQLite WAL checkpointing during streaming) are outside its scope.
- Patching clears the PE checksum and Authenticode security directory (`antigravity`'s Electron host launches `language_server` directly without signature checks, though third-party AV/endpoint tools may flag modified local binaries).
- Provided **AS IS** under the MIT License. Use at your own risk; always keep the `.agy-fix.bak` backup.

#!/usr/bin/env python3
"""
agy_logprogress_fix.py — Symbol-driven binary patcher for Google Antigravity's
LogProgress O(T^2) quadratic disk write amplification bug.

Zero external dependencies (Python 3.8+ standard library only).

Fixes two coupled behaviors in Antigravity's language_server binary:
  1. (*taskImpl).LogProgress(ctx, content, overwrite):
     Routes overwrite=false through fs.Path.AppendFile (O_WRONLY|O_CREATE|O_APPEND)
     instead of fs.Path.ReadFile + append + fs.Path.WriteFile.
  2. (*runningCommand).waitInBackground.func1:
     Detects when the accumulated command output only appended new valid UTF-8
     bytes since the last tick, passing only the new delta with overwrite=false
     instead of rewriting the entire output file every second.
"""

from __future__ import annotations

import argparse
import bisect
import datetime as _dt
import hashlib
import json
import os
import platform
import re
import shutil
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple


MARKER = b"AGYLPFX1"
BACKUP_SUFFIX = ".agy-fix.bak"
META_SUFFIX = ".agy-fix.json"
TMP_SUFFIX = ".agy-fix.tmp"
OLD_SUFFIX = ".agy-fix.old"

# Required Go symbol suffixes / exact names
SYM_LOG_PROGRESS = "framework/task/task.(*taskImpl).LogProgress"
SYM_WRITE_FILE = "internal/fs/fs.Path.WriteFile"
SYM_APPEND_FILE = "internal/fs/fs.Path.AppendFile"
SYM_STR_TO_SLICE = "runtime.stringtoslicebyte"
SYM_WAIT_FUNC1 = "internal/tools/tools.(*runningCommand).waitInBackground.func1"
SYM_TO_VALID_UTF8 = "internal/goutils/goutils.ToValidUTF8StringWithReplacement"


class PatchError(RuntimeError):
    """Raised when binary parsing, validation, or patching fails."""


@dataclass
class Section:
    name: str
    va: int
    vsize: int
    raw_off: int
    raw_size: int
    is_exec: bool = False


@dataclass
class BinaryImage:
    fmt: str  # "PE", "ELF", "MACHO"
    arch: str
    img_base: int
    sections: List[Section]
    text_sec: Section
    # PE-specific offsets (file offsets)
    pe_text_vsize_off: Optional[int] = None
    pe_checksum_off: Optional[int] = None
    pe_security_dd_off: Optional[int] = None

    def va_to_off(self, va: int) -> Optional[int]:
        for s in self.sections:
            span = max(s.vsize, s.raw_size)
            if s.va <= va < s.va + span:
                rel = va - s.va
                if rel < s.raw_size:
                    return s.raw_off + rel
                return None
        return None

    def off_to_va(self, off: int) -> Optional[int]:
        for s in self.sections:
            if s.raw_off <= off < s.raw_off + s.raw_size:
                return s.va + (off - s.raw_off)
        return None


@dataclass
class GoFunc:
    va: int
    end_va: int
    name: str


@dataclass
class PclntabInfo:
    pcln_off: int
    base_va: int
    pclntab_end_va: int
    funcs: List[GoFunc]
    vas: List[int]

    def find_exact_or_suffix(self, target: str, exact: bool = False) -> GoFunc:
        matches = [
            f for f in self.funcs
            if (f.name == target if exact else f.name.endswith(target))
        ]
        if len(matches) == 1:
            return matches[0]
        if not matches:
            raise PatchError(f"Required Go symbol not found: {target}")
        # Prefer shortest match or exact match if multiple
        for f in matches:
            if f.name == target:
                return f
        if len(matches) > 1:
            names = ", ".join(m.name for m in matches[:5])
            raise PatchError(f"Ambiguous Go symbol {target!r}: {names}")
        return matches[0]

    def lookup(self, va: int) -> str:
        idx = bisect.bisect_right(self.vas, va) - 1
        if idx >= 0 and self.funcs[idx].va <= va < self.funcs[idx].end_va:
            f = self.funcs[idx]
            return f"{f.name}+{hex(va - f.va)}" if va != f.va else f.name
        return "<unknown>"


@dataclass
class PatchPlan:
    # Patch 1: (*taskImpl).LogProgress
    lp_func: GoFunc
    lp_frame_size: int
    lp_ov_rsp_off: int
    lp_t_rsp_off: int
    lp_ctx_itab_rsp_off: int
    lp_ctx_data_rsp_off: int
    lp_perm: int
    lp_je_va: int
    lp_jmp_va: int
    lp_merge_va: int
    lp_patch_start_va: int
    lp_write_call_va: int
    lp_ret_va: int
    lp_write_file_va: int
    lp_append_file_va: int

    # Patch 2: (*runningCommand).waitInBackground.func1
    wb_func: GoFunc
    wb_hook_va: int
    wb_utf8_call_va: int
    wb_ov_mov_va: int
    wb_out_ptr_off: int
    wb_out_len_off: int
    wb_last_str_off: int
    wb_flag_off: int
    cave_va: int
    cave_stub: bytes
    cave_total_len: int

    # Resolved expected bytes
    p1_orig_je: bytes = b"\x84\xd2\x74"  # prefix check
    p1_patch_bytes: bytes = b""
    p2_hook_bytes: bytes = b""
    p2_ov_mov_bytes: bytes = b""


# ---------------------------------------------------------------------------
# Binary container parsers (PE32+ x86_64, ELF64 x86_64, Mach-O 64 x86_64)
# ---------------------------------------------------------------------------

def parse_binary_image(data: bytes) -> BinaryImage:
    if len(data) < 64:
        raise PatchError("File too small to be a valid executable")

    if data[:2] == b"MZ":
        return _parse_pe64(data)
    if data[:4] == b"\x7fELF":
        return _parse_elf64(data)
    magic_le = struct.unpack_from("<I", data, 0)[0]
    if magic_le in (0xFEEDFACF, 0xCFFAEDFE):
        return _parse_macho64(data)
    raise PatchError("Unsupported executable format (expected PE32+, ELF64, or Mach-O 64)")


def _parse_pe64(data: bytes) -> BinaryImage:
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off:pe_off + 4] != b"PE\x00\x00":
        raise PatchError("Invalid PE signature")
    machine, nsec = struct.unpack_from("<HH", data, pe_off + 4)
    if machine != 0x8664:
        raise PatchError(f"Unsupported PE architecture {hex(machine)} (expected x86_64 0x8664)")
    opt_sz = struct.unpack_from("<H", data, pe_off + 20)[0]
    opt_off = pe_off + 24
    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic != 0x20B:
        raise PatchError(f"Unsupported PE optional header magic {hex(magic)} (expected PE32+ 0x20b)")

    img_base = struct.unpack_from("<Q", data, opt_off + 24)[0]
    checksum_off = opt_off + 64
    num_dd = struct.unpack_from("<I", data, opt_off + 108)[0]
    security_dd_off = (opt_off + 112 + 4 * 8) if num_dd > 4 else None

    sec_table_off = opt_off + opt_sz
    sections: List[Section] = []
    text_sec: Optional[Section] = None
    pe_text_vsize_off: Optional[int] = None

    for i in range(nsec):
        ent_off = sec_table_off + i * 40
        raw_name, vsize, rva, rsz, rptr, _, _, _, _, chars = struct.unpack_from(
            "<8sIIIIIIHHI", data, ent_off
        )
        name = raw_name.rstrip(b"\x00").decode("ascii", errors="ignore")
        sec = Section(
            name=name,
            va=img_base + rva,
            vsize=vsize,
            raw_off=rptr,
            raw_size=rsz,
            is_exec=bool(chars & 0x20000000),
        )
        sections.append(sec)
        if name == ".text" and text_sec is None:
            text_sec = sec
            pe_text_vsize_off = ent_off + 8

    if text_sec is None:
        raise PatchError("PE binary has no .text section")

    return BinaryImage(
        fmt="PE",
        arch="x86_64",
        img_base=img_base,
        sections=sections,
        text_sec=text_sec,
        pe_text_vsize_off=pe_text_vsize_off,
        pe_checksum_off=checksum_off,
        pe_security_dd_off=security_dd_off,
    )


def _parse_elf64(data: bytes) -> BinaryImage:
    if data[4] != 2 or data[5] != 1:
        raise PatchError("Only 64-bit little-endian ELF is supported")
    e_machine = struct.unpack_from("<H", data, 18)[0]
    if e_machine != 62:
        raise PatchError(f"Unsupported ELF architecture {e_machine} (expected x86_64 / EM_X86_64=62)")
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    if e_shoff == 0 or e_shnum == 0:
        raise PatchError("ELF has no section headers")

    shstr_off = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    shstr_sz = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 32)[0]
    shstr = data[shstr_off:shstr_off + shstr_sz]

    sections: List[Section] = []
    text_sec: Optional[Section] = None
    for i in range(e_shnum):
        ent = e_shoff + i * e_shentsize
        sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from(
            "<IIQQQQ", data, ent
        )
        end = shstr.find(b"\x00", sh_name)
        name = shstr[sh_name:end].decode("ascii", errors="ignore") if end != -1 else ""
        if sh_addr == 0 or sh_type == 8:  # SHT_NOBITS
            continue
        sec = Section(
            name=name,
            va=sh_addr,
            vsize=sh_size,
            raw_off=sh_offset,
            raw_size=sh_size,
            is_exec=bool(sh_flags & 0x4),
        )
        sections.append(sec)
        if name == ".text" and text_sec is None:
            text_sec = sec

    if text_sec is None:
        raise PatchError("ELF binary has no .text section")

    return BinaryImage(fmt="ELF", arch="x86_64", img_base=0, sections=sections, text_sec=text_sec)


def _parse_macho64(data: bytes) -> BinaryImage:
    magic = struct.unpack_from("<I", data, 0)[0]
    if magic != 0xFEEDFACF:
        raise PatchError("Only 64-bit little-endian Mach-O is supported (universal binaries must be thinned first)")
    cputype, _, _, ncmds, sizeofcmds, _, _ = struct.unpack_from("<IIIIIII", data, 4)
    if cputype != 0x01000007:
        raise PatchError(f"Unsupported Mach-O cputype {hex(cputype)} (expected x86_64 0x01000007)")

    pos = 32
    sections: List[Section] = []
    text_sec: Optional[Section] = None
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, pos)
        if cmd == 0x19:  # LC_SEGMENT_64
            nsects = struct.unpack_from("<I", data, pos + 64)[0]
            spos = pos + 72
            for _ in range(nsects):
                sectname, segname, addr, size, offset, _, _, _, flags = struct.unpack_from(
                    "<16s16sQQIIIII", data, spos
                )
                sname = sectname.rstrip(b"\x00").decode("ascii", errors="ignore")
                sec = Section(
                    name=sname,
                    va=addr,
                    vsize=size,
                    raw_off=offset,
                    raw_size=size,
                    is_exec=(sname == "__text"),
                )
                if offset > 0 and size > 0:
                    sections.append(sec)
                if sname == "__text" and text_sec is None:
                    text_sec = sec
                spos += 80
        pos += cmdsize

    if text_sec is None:
        raise PatchError("Mach-O binary has no __text section")

    return BinaryImage(fmt="MACHO", arch="x86_64", img_base=0, sections=sections, text_sec=text_sec)


# ---------------------------------------------------------------------------
# Go 1.20+ .gopclntab parser
# ---------------------------------------------------------------------------

def parse_gopclntab(data: bytes, img: BinaryImage) -> PclntabInfo:
    magic = b"\xf1\xff\xff\xff\x00\x00"
    candidates: List[int] = []
    for sec in img.sections:
        if sec.is_exec:
            continue
        blob = data[sec.raw_off:sec.raw_off + sec.raw_size]
        idx = 0
        while True:
            hit = blob.find(magic, idx)
            if hit == -1:
                break
            candidates.append(sec.raw_off + hit)
            idx = hit + 1

    # Fallback full scan if section classification missed it
    if not candidates:
        idx = 0
        while True:
            hit = data.find(magic, idx)
            if hit == -1:
                break
            candidates.append(hit)
            idx = hit + 1

    best: Optional[PclntabInfo] = None
    for off in candidates:
        if off + 72 > len(data):
            continue
        m, pad1, pad2, min_lc, ptr_size = struct.unpack_from("<IBBBB", data, off)
        if m != 0xFFFFFFF1 or pad1 != 0 or pad2 != 0 or min_lc != 1 or ptr_size != 8:
            continue
        nfunc, nfiles, text_start, funcname_off, cu_off, filetab_off, pctab_off, pcln_off = (
            struct.unpack_from("<8Q", data, off + 8)
        )
        if nfunc < 1000 or nfunc > 2_000_000:
            continue
        ftab = off + pcln_off
        fn_base = off + funcname_off
        if ftab + (nfunc + 1) * 8 > len(data) or fn_base >= len(data):
            continue

        # Validate text_start vs .text VA
        base_va = text_start if text_start >= img.text_sec.va else img.text_sec.va
        if text_start == 0:
            base_va = img.text_sec.va

        # Verify first entry is sane
        first_entry, first_info = struct.unpack_from("<II", data, ftab)
        if ftab + first_info + 8 > len(data):
            continue

        funcs: List[GoFunc] = []
        vas: List[int] = []
        for i in range(nfunc):
            entry_off, info_off = struct.unpack_from("<II", data, ftab + i * 8)
            next_entry_off = struct.unpack_from("<I", data, ftab + (i + 1) * 8)[0]
            if ftab + info_off + 8 > len(data):
                break
            _, name_off = struct.unpack_from("<Ii", data, ftab + info_off)
            if name_off < 0 or fn_base + name_off >= len(data):
                continue
            end = data.find(b"\x00", fn_base + name_off)
            if end == -1:
                continue
            fname = data[fn_base + name_off:end].decode("utf-8", errors="ignore")
            va = base_va + entry_off
            end_va = base_va + next_entry_off
            funcs.append(GoFunc(va=va, end_va=end_va, name=fname))
            vas.append(va)

        if len(funcs) == nfunc:
            end_entry_off = struct.unpack_from("<I", data, ftab + nfunc * 8)[0]
            best = PclntabInfo(
                pcln_off=off,
                base_va=base_va,
                pclntab_end_va=base_va + end_entry_off,
                funcs=funcs,
                vas=vas,
            )
            break

    if best is None:
        raise PatchError("Could not locate a valid Go 1.20+ gopclntab table in binary")
    return best


# ---------------------------------------------------------------------------
# Dynamic instruction discovery & patch planning
# ---------------------------------------------------------------------------

def _find_direct_calls(code: bytes, start_va: int, target_va: int) -> List[int]:
    """Return all VAs of `e8 rel32` inside `code` calling `target_va`."""
    hits: List[int] = []
    idx = 0
    limit = len(code) - 5
    while idx <= limit:
        pos = code.find(b"\xe8", idx)
        if pos == -1 or pos > limit:
            break
        rel = struct.unpack_from("<i", code, pos + 1)[0]
        va = start_va + pos
        if va + 5 + rel == target_va:
            hits.append(va)
        idx = pos + 1
    return hits


def _find_lea_riprel(code: bytes, start_va: int, reg_opcode_byte: int) -> List[Tuple[int, int]]:
    """Find `48 8d <modrm_rip> rel32` or `4c 8d <modrm_rip> rel32`; return [(va, disp_target)]."""
    # Not needed if we assemble cleanly; kept for verify.
    return []


def build_patch_plan(data: bytes, img: BinaryImage, pcln: PclntabInfo) -> PatchPlan:
    lp_func = pcln.find_exact_or_suffix(SYM_LOG_PROGRESS)
    write_file_func = pcln.find_exact_or_suffix(SYM_WRITE_FILE)
    append_file_func = pcln.find_exact_or_suffix(SYM_APPEND_FILE)
    str_to_slice_func = pcln.find_exact_or_suffix(SYM_STR_TO_SLICE, exact=True)
    wb_func = pcln.find_exact_or_suffix(SYM_WAIT_FUNC1)
    utf8_func = pcln.find_exact_or_suffix(SYM_TO_VALID_UTF8)

    # --- Discover Patch 1 layout inside (*taskImpl).LogProgress ---
    lp_off = img.va_to_off(lp_func.va)
    lp_end_off = img.va_to_off(lp_func.end_va)
    if lp_off is None or lp_end_off is None:
        raise PatchError("LogProgress VA outside mapped binary sections")
    lp_code = data[lp_off:lp_end_off]

    # 1. frame_size from `push rbp; mov rbp, rsp; sub rsp, imm`
    m_sub32 = re.search(rb"\x55\x48\x89\xe5\x48\x81\xec(....)", lp_code[:96], re.DOTALL)
    m_sub8 = re.search(rb"\x55\x48\x89\xe5\x48\x83\xec(.)", lp_code[:96], re.DOTALL)
    if m_sub32:
        frame_size = struct.unpack("<I", m_sub32.group(1))[0]
    elif m_sub8:
        frame_size = struct.unpack("<B", m_sub8.group(1))[0]
    else:
        raise PatchError("Could not find frame allocation `sub rsp, imm` in LogProgress prologue")

    # 2. ov_rsp_off from `mov BYTE PTR [rsp+disp], r8b`
    m_ov32 = re.search(rb"\x44\x88\x84\x24(....)", lp_code[:128], re.DOTALL)
    m_ov8 = re.search(rb"\x44\x88\x44\x24(.)", lp_code[:128], re.DOTALL)
    if m_ov32:
        ov_rsp_off = struct.unpack("<I", m_ov32.group(1))[0]
    elif m_ov8:
        ov_rsp_off = struct.unpack("<B", m_ov8.group(1))[0]
    else:
        raise PatchError("Could not find overwrite bool spill `[rsp+disp], r8b` in LogProgress")

    # 3. `call runtime.stringtoslicebyte` preceded by `test dl, dl; je rel8` and followed by `jmp rel32`
    sts_calls = _find_direct_calls(lp_code, lp_func.va, str_to_slice_func.va)
    if len(sts_calls) != 1:
        raise PatchError(f"Expected 1 call to stringtoslicebyte in LogProgress, found {len(sts_calls)}")
    sts_va = sts_calls[0]
    sts_pos = sts_va - lp_func.va

    # Search backwards up to 48 bytes from sts_pos for `84 d2 74 <rel8>`
    pre_sts = lp_code[max(0, sts_pos - 48):sts_pos]
    m_je = None
    for m in re.finditer(rb"\x84\xd2\x74(.)", pre_sts, re.DOTALL):
        m_je = m
    if m_je is None:
        raise PatchError("Could not find `test dl, dl; je rel8` before stringtoslicebyte in LogProgress")
    je_pos = max(0, sts_pos - 48) + m_je.start() + 2  # points directly at `74 <rel8>`
    je_va = lp_func.va + je_pos

    jmp_pos = sts_pos + 5
    if lp_code[jmp_pos:jmp_pos + 1] != b"\xe9":
        raise PatchError("Expected `jmp rel32` immediately after `call stringtoslicebyte` in LogProgress")
    jmp_va = lp_func.va + jmp_pos
    merge_va = jmp_va + 5 + struct.unpack_from("<i", lp_code, jmp_pos + 1)[0]
    if not (lp_func.va < merge_va < lp_func.end_va):
        raise PatchError("Decoded merge_va is outside LogProgress")

    # 4. `call fs.Path.WriteFile` followed by `leave; ret` (the final write call at merge_va tail)
    wf_calls = _find_direct_calls(lp_code, lp_func.va, write_file_func.va)
    tail_wf = [va for va in wf_calls if va > merge_va and lp_code[(va - lp_func.va) + 5:(va - lp_func.va) + 7] == b"\xc9\xc3"]
    if len(tail_wf) != 1:
        raise PatchError(f"Expected 1 tail WriteFile call followed by leave;ret in LogProgress, found {len(tail_wf)}")
    write_call_va = tail_wf[0]
    ret_va = write_call_va + 5

    # 5. Extract t_rsp_off, ctx_itab_rsp_off, ctx_data_rsp_off, perm from [merge_va .. write_call_va]
    tail_slice = lp_code[merge_va - lp_func.va:write_call_va - lp_func.va]
    # `mov rdx, QWORD PTR [rsp+disp32]` (48 8b 94 24 ...) or disp8 (48 8b 54 24 ...)
    m_t32 = re.match(rb"\x48\x8b\x94\x24(....)", tail_slice, re.DOTALL)
    m_t8 = re.match(rb"\x48\x8b\x54\x24(.)", tail_slice, re.DOTALL)
    if m_t32:
        t_rsp_off = struct.unpack("<I", m_t32.group(1))[0]
    elif m_t8:
        t_rsp_off = struct.unpack("<B", m_t8.group(1))[0]
    else:
        raise PatchError("Could not decode `mov rdx, [rsp+disp]` at LogProgress merge point")

    m_perm = re.search(rb"\xc7\x04\x24(....)", tail_slice, re.DOTALL)
    if not m_perm:
        raise PatchError("Could not decode `mov DWORD PTR [rsp], perm` at LogProgress tail")
    perm = struct.unpack("<I", m_perm.group(1))[0]

    # `mov rsi, [rsp+disp32]` (48 8b b4 24 ...) or disp8 (48 8b 74 24 ...)
    m_ci32 = re.search(rb"\x48\x8b\xb4\x24(....)", tail_slice, re.DOTALL)
    m_ci8 = re.search(rb"\x48\x8b\x74\x24(.)", tail_slice, re.DOTALL)
    if m_ci32:
        ctx_itab_rsp_off = struct.unpack("<I", m_ci32.group(1))[0]
    elif m_ci8:
        ctx_itab_rsp_off = struct.unpack("<B", m_ci8.group(1))[0]
    else:
        raise PatchError("Could not decode `mov rsi, [rsp+disp]` (ctx.itab) at LogProgress tail")

    # `mov r8, [rsp+disp32]` (4c 8b 84 24 ...) or disp8 (4c 8b 44 24 ...)
    m_cd32 = re.search(rb"\x4c\x8b\x84\x24(....)", tail_slice, re.DOTALL)
    m_cd8 = re.search(rb"\x4c\x8b\x44\x24(.)", tail_slice, re.DOTALL)
    if m_cd32:
        ctx_data_rsp_off = struct.unpack("<I", m_cd32.group(1))[0]
    elif m_cd8:
        ctx_data_rsp_off = struct.unpack("<B", m_cd8.group(1))[0]
    else:
        raise PatchError("Could not decode `mov r8, [rsp+disp]` (ctx.data) at LogProgress tail")

    # 6. Check dead `mov rbx,[rsp+..]; mov rcx,[rsp+..]; mov rax,[rsp+..]` (15 bytes) before merge_va
    pre_merge = lp_code[merge_va - lp_func.va - 15:merge_va - lp_func.va]
    if re.fullmatch(rb"\x48\x8b\x5c\x24.\x48\x8b\x4c\x24.\x48\x8b\x44\x24.", pre_merge, re.DOTALL):
        patch_start_va = merge_va - 15
    else:
        raise PatchError("Expected 15-byte slice reload block immediately before merge_va in LogProgress")

    # Verify rbp-relative signed 8-bit offsets fit in [-128, 127]
    for label, rsp_off in [
        ("t_rsp_off", t_rsp_off),
        ("ctx_itab_rsp_off", ctx_itab_rsp_off),
        ("ctx_data_rsp_off", ctx_data_rsp_off),
        ("ov_rsp_off", ov_rsp_off),
    ]:
        rel = rsp_off - frame_size
        if not (-128 <= rel <= 127):
            raise PatchError(f"LogProgress {label} ({hex(rsp_off)}) relative to RBP ({rel}) out of disp8 range")

    available_p1 = (ret_va - 2) - patch_start_va
    if available_p1 < 72:
        raise PatchError(f"Insufficient space for LogProgress in-place patch: {available_p1} < 72 bytes")

    # --- Discover Patch 2 layout inside (*runningCommand).waitInBackground.func1 ---
    wb_off = img.va_to_off(wb_func.va)
    wb_end_off = img.va_to_off(wb_func.end_va)
    if wb_off is None or wb_end_off is None:
        raise PatchError("waitInBackground.func1 VA outside mapped binary sections")
    wb_code = data[wb_off:wb_end_off]

    utf8_calls = _find_direct_calls(wb_code, wb_func.va, utf8_func.va)
    if len(utf8_calls) != 1:
        raise PatchError(
            f"Expected 1 call to ToValidUTF8StringWithReplacement in waitInBackground.func1, found {len(utf8_calls)}"
        )
    utf8_call_va = utf8_calls[0]
    utf8_pos = utf8_call_va - wb_func.va
    if utf8_pos < 10:
        raise PatchError("Unexpected position of ToValidUTF8StringWithReplacement call")

    hook_va = utf8_call_va - 10
    pre_utf8 = wb_code[utf8_pos - 10:utf8_pos]
    m_pre = re.fullmatch(rb"\x48\x8b\x44\x24(.)\x48\x8b\x5c\x24(.)", pre_utf8, re.DOTALL)
    if not m_pre:
        raise PatchError("Could not match `mov rax,[rsp+u8]; mov rbx,[rsp+u8]` before ToValidUTF8 call")
    out_ptr_off = m_pre.group(1)[0]
    out_len_off = m_pre.group(2)[0]

    # Find `mov rcx, [rsp+disp]; cmp [rcx+8], rbx` earlier in wb_code
    m_last32 = re.search(rb"\x48\x8b\x8c\x24(....)\x48\x39\x59\x08", wb_code[:utf8_pos], re.DOTALL)
    m_last8 = re.search(rb"\x48\x8b\x4c\x24(.)\x48\x39\x59\x08", wb_code[:utf8_pos], re.DOTALL)
    if m_last32:
        last_str_off = struct.unpack("<I", m_last32.group(1))[0]
    elif m_last8:
        last_str_off = struct.unpack("<B", m_last8.group(1))[0]
    else:
        raise PatchError("Could not locate `lastLoggedOutput` string pointer load in waitInBackground.func1")

    # Find `mov r8d, 1` (41 b8 01 00 00 00) between utf8_call_va+5 and indirect `call rdx` (ff d2)
    post_utf8 = wb_code[utf8_pos + 5:]
    m_call_rdx = post_utf8.find(b"\xff\xd2")
    if m_call_rdx == -1:
        raise PatchError("Could not locate indirect `call rdx` (LogProgress) after ToValidUTF8")
    m_ov = re.search(rb"\x41\xb8\x01\x00\x00\x00", post_utf8[:m_call_rdx])
    if not m_ov:
        raise PatchError("Could not locate `mov r8d, 1` before LogProgress call in waitInBackground.func1")
    ov_mov_va = (utf8_call_va + 5) + m_ov.start()

    flag_off = 0x2F
    if out_ptr_off <= flag_off or out_len_off <= flag_off or last_str_off <= flag_off:
        raise PatchError(
            f"Scratch byte [rsp+{hex(flag_off)}] overlaps local variable slot "
            f"(ptr={hex(out_ptr_off)}, len={hex(out_len_off)}, last={hex(last_str_off)})"
        )

    # --- Locate safe code cave in .text padding after pclntab_end_va ---
    cave_va = _find_text_cave(data, img, pcln.pclntab_end_va, hook_va, min_bytes=128)

    # Build stub and check size
    stub_core = _assemble_cave_stub(
        cave_va=cave_va,
        utf8_call_va=utf8_call_va,
        out_ptr_off=out_ptr_off,
        out_len_off=out_len_off,
        last_str_off=last_str_off,
        flag_off=flag_off,
    )
    cave_stub = stub_core + MARKER
    if len(cave_stub) > 160:
        raise PatchError(f"Assembled cave stub unexpectedly large ({len(cave_stub)}B)")

    # Re-verify exact cave capacity at cave_va
    cave_off = img.va_to_off(cave_va)
    if cave_off is None:
        raise PatchError("Cave VA unmapped")
    text_raw_end = img.text_sec.raw_off + img.text_sec.raw_size
    if cave_off + len(cave_stub) > text_raw_end:
        raise PatchError("Cave stub overflows .text raw section bounds")

    plan = PatchPlan(
        lp_func=lp_func,
        lp_frame_size=frame_size,
        lp_ov_rsp_off=ov_rsp_off,
        lp_t_rsp_off=t_rsp_off,
        lp_ctx_itab_rsp_off=ctx_itab_rsp_off,
        lp_ctx_data_rsp_off=ctx_data_rsp_off,
        lp_perm=perm,
        lp_je_va=je_va,
        lp_jmp_va=jmp_va,
        lp_merge_va=merge_va,
        lp_patch_start_va=patch_start_va,
        lp_write_call_va=write_call_va,
        lp_ret_va=ret_va,
        lp_write_file_va=write_file_func.va,
        lp_append_file_va=append_file_func.va,
        wb_func=wb_func,
        wb_hook_va=hook_va,
        wb_utf8_call_va=utf8_call_va,
        wb_ov_mov_va=ov_mov_va,
        wb_out_ptr_off=out_ptr_off,
        wb_out_len_off=out_len_off,
        wb_last_str_off=last_str_off,
        wb_flag_off=flag_off,
        cave_va=cave_va,
        cave_stub=cave_stub,
        cave_total_len=len(cave_stub),
    )

    plan.p1_patch_bytes = _assemble_logprogress_patch(plan)
    plan.p2_hook_bytes = b"\xe9" + struct.pack("<i", cave_va - (hook_va + 5)) + (b"\x90" * 5)
    plan.p2_ov_mov_bytes = bytes([0x44, 0x0F, 0xB6, 0x44, 0x24, flag_off])  # movzx r8d, BYTE PTR [rsp+flag_off]
    return plan


def _find_text_cave(data: bytes, img: BinaryImage, pclntab_end_va: int, hook_va: int, min_bytes: int = 128) -> int:
    text = img.text_sec
    text_raw_end = text.raw_off + text.raw_size
    # Candidate 1: aligned tail padding of .text virtual size (outside all Go functions)
    vtail_va = (text.va + text.vsize + 15) & ~15
    if vtail_va >= pclntab_end_va:
        vtail_off = text.raw_off + (vtail_va - text.va)
        if vtail_off + min_bytes <= text_raw_end:
            slice_bytes = data[vtail_off:vtail_off + min_bytes]
            if all(b in (0xCC, 0x00) for b in slice_bytes) and abs(vtail_va - hook_va) < 0x7FFF0000:
                return vtail_va

    # Candidate 2: scan .text after pclntab_end_va for >= min_bytes contiguous 0xCC or 0x00
    search_start_va = max(pclntab_end_va, text.va)
    search_start_off = text.raw_off + (search_start_va - text.va)
    region = data[search_start_off:text_raw_end]
    for pattern in (rb"\xcc{" + str(min_bytes).encode() + rb",}", rb"\x00{" + str(min_bytes).encode() + rb",}"):
        m = re.search(pattern, region)
        if m:
            raw_off = search_start_off + m.start()
            aligned_off = (raw_off + 15) & ~15
            avail = search_start_off + m.end() - aligned_off
            if avail >= min_bytes:
                va = text.va + (aligned_off - text.raw_off)
                if abs(va - hook_va) < 0x7FFF0000:
                    return va

    raise PatchError(f"No >= {min_bytes}-byte safe code cave found in .text past Go pclntab")


def _i8(val: int) -> bytes:
    return struct.pack("<b", val)


def _assemble_logprogress_patch(plan: PatchPlan) -> bytes:
    """
    Assemble the exact replacement block spanning [lp_patch_start_va .. lp_ret_va).
    Preserves the exact Go GC StackMap at `ret_va` by placing `call rdx` at `ret_va - 2`.
    """
    rbp_t = _i8(plan.lp_t_rsp_off - plan.lp_frame_size)
    rbp_ctx_itab = _i8(plan.lp_ctx_itab_rsp_off - plan.lp_frame_size)
    rbp_ctx_data = _i8(plan.lp_ctx_data_rsp_off - plan.lp_frame_size)
    rbp_ov = _i8(plan.lp_ov_rsp_off - plan.lp_frame_size)

    buf = bytearray()
    buf += b"\x48\x8b\x55" + rbp_t                  # mov  rdx, QWORD PTR [rbp + rbp_t]
    buf += b"\x4c\x8b\x22"                          # mov  r12, QWORD PTR [rdx]
    buf += b"\x4c\x8b\x6a\x08"                      # mov  r13, QWORD PTR [rdx+0x8]
    buf += b"\x4c\x8b\x7a\x10"                      # mov  r15, QWORD PTR [rdx+0x10]
    buf += b"\x48\x8b\x7a\x18"                      # mov  rdi, QWORD PTR [rdx+0x18]
    buf += b"\xc7\x04\x24" + struct.pack("<I", plan.lp_perm)  # mov DWORD PTR [rsp], perm
    buf += b"\x48\x8b\x75" + rbp_ctx_itab           # mov  rsi, QWORD PTR [rbp + rbp_ctx_itab]
    buf += b"\x4c\x8b\x45" + rbp_ctx_data           # mov  r8,  QWORD PTR [rbp + rbp_ctx_data]
    buf += b"\x49\x89\xc1"                          # mov  r9,  rax (buf.ptr)
    buf += b"\x49\x89\xda"                          # mov  r10, rbx (buf.len)
    buf += b"\x49\x89\xcb"                          # mov  r11, rcx (buf.cap)
    buf += b"\x4c\x89\xe0"                          # mov  rax, r12
    buf += b"\x4c\x89\xeb"                          # mov  rbx, r13
    buf += b"\x4c\x89\xf9"                          # mov  rcx, r15

    # lea rdx, [rip + disp32] -> WriteFile
    lea1_va = plan.lp_patch_start_va + len(buf)
    buf += b"\x48\x8d\x15" + struct.pack("<i", plan.lp_write_file_va - (lea1_va + 7))

    # cmp BYTE PTR [rbp + rbp_ov], 0 ; jne +7
    buf += b"\x80\x7d" + rbp_ov + b"\x00"
    buf += b"\x75\x07"

    # lea rdx, [rip + disp32] -> AppendFile
    lea2_va = plan.lp_patch_start_va + len(buf)
    buf += b"\x48\x8d\x15" + struct.pack("<i", plan.lp_append_file_va - (lea2_va + 7))

    total_span = plan.lp_ret_va - plan.lp_patch_start_va
    nops_needed = total_span - 2 - len(buf)
    if nops_needed < 0:
        raise PatchError(f"LogProgress block overflow by {-nops_needed} bytes")
    buf += b"\x90" * nops_needed
    buf += b"\xff\xd2"  # call rdx  (returns directly to lp_ret_va)
    assert len(buf) == total_span
    return bytes(buf)


def _assemble_cave_stub(
    cave_va: int,
    utf8_call_va: int,
    out_ptr_off: int,
    out_len_off: int,
    last_str_off: int,
    flag_off: int,
) -> bytes:
    """
    Assemble the delta-detection cave stub for (*runningCommand).waitInBackground.func1.

    Uses only volatile scratch registers (rax, rbx, rcx, rdx, rsi, rdi, r8, r9, r10)
    before `call goutils.ToValidUTF8StringWithReplacement`, makes ZERO calls,
    and jumps directly to `utf8_call_va` with `(rax=ptr, rbx=len)` and `[rsp+flag_off]`.
    """
    code = bytearray()

    # mov BYTE PTR [rsp+flag_off], 1
    code += bytes([0xC6, 0x44, 0x24, flag_off, 0x01])
    # mov r8, QWORD PTR [rsp+out_ptr_off]
    code += bytes([0x4C, 0x8B, 0x44, 0x24, out_ptr_off])
    # mov r9, QWORD PTR [rsp+out_len_off]
    code += bytes([0x4C, 0x8B, 0x4C, 0x24, out_len_off])
    # mov rdx, QWORD PTR [rsp+last_str_off]
    if last_str_off <= 0x7F:
        code += bytes([0x48, 0x8B, 0x54, 0x24, last_str_off])
    else:
        code += b"\x48\x8b\x94\x24" + struct.pack("<I", last_str_off)
    # test rdx, rdx ; je .fallback
    code += b"\x48\x85\xd2"
    je_nil_pos = len(code)
    code += b"\x74\x00"
    # mov rcx, QWORD PTR [rdx+8]  (lastLen)
    code += b"\x48\x8b\x4a\x08"
    # test rcx, rcx ; jle .fallback
    code += b"\x48\x85\xc9"
    jle_empty_pos = len(code)
    code += b"\x7e\x00"
    # cmp r9, rcx ; jbe .fallback  (newLen <= lastLen -> full write)
    code += b"\x49\x39\xc9"
    jbe_len_pos = len(code)
    code += b"\x76\x00"

    # UTF-8 boundary check: ensure new[lastLen] is NOT a continuation byte (10xxxxxx)
    # mov al, BYTE PTR [r8+rcx]
    code += b"\x41\x8a\x04\x08"
    # and al, 0xc0 ; cmp al, 0x80 ; je .fallback
    code += b"\x24\xc0\x3c\x80"
    je_utf8_pos = len(code)
    code += b"\x74\x00"

    # Prefix equality check: compare new[0:lastLen] == last[0:lastLen]
    # mov rdi, r8 ; mov rsi, QWORD PTR [rdx] ; mov r10, rcx ; cld
    code += b"\x4c\x89\xc7"
    code += b"\x48\x8b\x32"
    code += b"\x49\x89\xca"
    code += b"\xfc"
    # shr rcx, 3 ; repe cmpsq ; jne .fallback
    code += b"\x48\xc1\xe9\x03"
    code += b"\xf3\x48\xa7"
    jne_q_pos = len(code)
    code += b"\x75\x00"
    # mov rcx, r10 ; and rcx, 7 ; repe cmpsb ; jne .fallback
    code += b"\x4c\x89\xd1"
    code += b"\x48\x83\xe1\x07"
    code += b"\xf3\xa6"
    jne_b_pos = len(code)
    code += b"\x75\x00"

    # Fast append path:
    # mov BYTE PTR [rsp+flag_off], 0
    code += bytes([0xC6, 0x44, 0x24, flag_off, 0x00])
    # lea rax, [r8+r10]
    code += b"\x4b\x8d\x04\x10"
    # mov rbx, r9 ; sub rbx, r10
    code += b"\x4c\x89\xcb\x4c\x29\xd3"
    # jmp utf8_call_va
    jmp_fast_va = cave_va + len(code)
    code += b"\xe9" + struct.pack("<i", utf8_call_va - (jmp_fast_va + 5))

    # .fallback:
    fallback_pos = len(code)
    for jpos in (je_nil_pos, jle_empty_pos, jbe_len_pos, je_utf8_pos, jne_q_pos, jne_b_pos):
        rel = fallback_pos - (jpos + 2)
        if not (-128 <= rel <= 127):
            raise PatchError("Short branch overflow in cave stub")
        code[jpos + 1] = rel & 0xFF

    # mov rax, r8 ; mov rbx, r9
    code += b"\x4c\x89\xc0\x4c\x89\xcb"
    # jmp utf8_call_va
    jmp_fb_va = cave_va + len(code)
    code += b"\xe9" + struct.pack("<i", utf8_call_va - (jmp_fb_va + 5))
    return bytes(code)


# ---------------------------------------------------------------------------
# Verification & status detection
# ---------------------------------------------------------------------------

def detect_status(data: bytes, img: BinaryImage, pcln: PclntabInfo) -> Tuple[str, Dict[str, object]]:
    """
    Detect whether `data` is UNPATCHED, PATCHED, or UNSUPPORTED.
    Returns (status_str, details_dict).
    """
    marker_pos = data.find(MARKER, img.text_sec.raw_off, img.text_sec.raw_off + img.text_sec.raw_size)
    if marker_pos != -1:
        # Verify patched invariants using symbol parsing
        details = _verify_patched_binary(data, img, pcln, marker_pos)
        return ("PATCHED" if details["valid"] else "CORRUPTED_PATCH"), details

    plan = build_patch_plan(data, img, pcln)
    return "UNPATCHED", {
        "format": img.fmt,
        "arch": img.arch,
        "log_progress_va": hex(plan.lp_func.va),
        "write_file_va": hex(plan.lp_write_file_va),
        "append_file_va": hex(plan.lp_append_file_va),
        "wait_func1_va": hex(plan.wb_func.va),
        "utf8_call_va": hex(plan.wb_utf8_call_va),
        "cave_va": hex(plan.cave_va),
        "cave_bytes": plan.cave_total_len,
    }


def _verify_patched_binary(data: bytes, img: BinaryImage, pcln: PclntabInfo, marker_pos: int) -> Dict[str, object]:
    lp_func = pcln.find_exact_or_suffix(SYM_LOG_PROGRESS)
    write_file_func = pcln.find_exact_or_suffix(SYM_WRITE_FILE)
    append_file_func = pcln.find_exact_or_suffix(SYM_APPEND_FILE)
    str_to_slice_func = pcln.find_exact_or_suffix(SYM_STR_TO_SLICE, exact=True)
    wb_func = pcln.find_exact_or_suffix(SYM_WAIT_FUNC1)
    utf8_func = pcln.find_exact_or_suffix(SYM_TO_VALID_UTF8)

    lp_off = img.va_to_off(lp_func.va)
    lp_end_off = img.va_to_off(lp_func.end_va)
    wb_off = img.va_to_off(wb_func.va)
    wb_end_off = img.va_to_off(wb_func.end_va)
    assert lp_off is not None and lp_end_off is not None and wb_off is not None and wb_end_off is not None
    lp_code = data[lp_off:lp_end_off]
    wb_code = data[wb_off:wb_end_off]

    # Check Patch 1: stringtoslicebyte has `90 90` before it, and `jmp` after it points to patch_start_va,
    # ending in `ff d2 c9 c3` with LEA refs to WriteFile and AppendFile
    sts_calls = _find_direct_calls(lp_code, lp_func.va, str_to_slice_func.va)
    p1_ok = False
    p1_reason = ""
    if len(sts_calls) == 1:
        sts_va = sts_calls[0]
        sts_pos = sts_va - lp_func.va
        jmp_pos = sts_pos + 5
        if lp_code[jmp_pos:jmp_pos + 1] == b"\xe9":
            jmp_va = lp_func.va + jmp_pos
            target_va = jmp_va + 5 + struct.unpack_from("<i", lp_code, jmp_pos + 1)[0]
            # Find `ff d2 c9 c3` after target_va
            tpos = target_va - lp_func.va
            tail_idx = lp_code.find(b"\xff\xd2\xc9\xc3", tpos)
            # Also check `84 d2 90 90` before sts_pos
            has_nopped_je = b"\x84\xd2\x90\x90" in lp_code[max(0, sts_pos - 48):sts_pos]
            if tail_idx != -1 and has_nopped_je:
                block = lp_code[tpos:tail_idx + 2]
                # Check both WriteFile and AppendFile RIP-relative LEAs exist in block
                has_wf = _block_has_rip_lea(block, target_va, write_file_func.va)
                has_af = _block_has_rip_lea(block, target_va, append_file_func.va)
                p1_ok = has_wf and has_af
                if not p1_ok:
                    p1_reason = f"LEA target check failed (wf={has_wf}, af={has_af})"
            else:
                p1_reason = "Missing nopped je or tail `call rdx; leave; ret`"
    else:
        p1_reason = "stringtoslicebyte call missing"

    # Check Patch 2: hook_va jumps into cave ending at marker_pos, cave jumps to utf8_call_va, ov_mov_va is `movzx r8d, [rsp+flag_off]`
    utf8_calls = _find_direct_calls(wb_code, wb_func.va, utf8_func.va)
    p2_ok = False
    p2_reason = ""
    cave_va = None
    if len(utf8_calls) == 1:
        utf8_call_va = utf8_calls[0]
        hook_pos = (utf8_call_va - 10) - wb_func.va
        hook_va = wb_func.va + hook_pos
        if hook_pos >= 0 and wb_code[hook_pos:hook_pos + 1] == b"\xe9" and wb_code[hook_pos + 5:hook_pos + 10] == b"\x90" * 5:
            cave_va = hook_va + 5 + struct.unpack_from("<i", wb_code, hook_pos + 1)[0]
            cave_off = img.va_to_off(cave_va)
            if cave_off is not None and cave_off < marker_pos <= cave_off + 200:
                cave_end_va = img.off_to_va(marker_pos + len(MARKER))
                # Check PE VirtualSize covers cave_end_va
                vsize_ok = True
                if img.fmt == "PE" and cave_end_va is not None:
                    vsize_ok = (img.text_sec.va + img.text_sec.vsize) >= cave_end_va
                # Check `movzx r8d, BYTE PTR [rsp+u8]` (44 0f b6 44 24 xx) before `ff d2`
                post = wb_code[(utf8_call_va + 5) - wb_func.va:]
                call_rdx = post.find(b"\xff\xd2")
                has_movzx = call_rdx != -1 and bool(re.search(rb"\x44\x0f\xb6\x44\x24.", post[:call_rdx], re.DOTALL))
                p2_ok = vsize_ok and has_movzx
                if not p2_ok:
                    p2_reason = f"vsize_ok={vsize_ok}, has_movzx={has_movzx}"
            else:
                p2_reason = "Cave marker offset mismatch"
        else:
            p2_reason = "Hook jmp+nops missing"
    else:
        p2_reason = "ToValidUTF8 call missing"

    return {
        "valid": p1_ok and p2_ok,
        "patch1_ok": p1_ok,
        "patch1_reason": p1_reason,
        "patch2_ok": p2_ok,
        "patch2_reason": p2_reason,
        "format": img.fmt,
        "arch": img.arch,
        "log_progress_va": hex(lp_func.va),
        "wait_func1_va": hex(wb_func.va),
        "cave_va": hex(cave_va) if cave_va is not None else None,
        "marker_offset": hex(marker_pos),
    }


def _block_has_rip_lea(block: bytes, block_va: int, target_va: int) -> bool:
    idx = 0
    while idx + 7 <= len(block):
        pos = block.find(b"\x48\x8d\x15", idx)
        if pos == -1 or pos + 7 > len(block):
            break
        disp = struct.unpack_from("<i", block, pos + 3)[0]
        if block_va + pos + 7 + disp == target_va:
            return True
        idx = pos + 1
    return False


# ---------------------------------------------------------------------------
# Apply / Restore / File Utilities
# ---------------------------------------------------------------------------

def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def apply_patch_bytes(orig: bytes) -> Tuple[bytes, PatchPlan]:
    img = parse_binary_image(orig)
    pcln = parse_gopclntab(orig, img)
    if orig.find(MARKER, img.text_sec.raw_off, img.text_sec.raw_off + img.text_sec.raw_size) != -1:
        raise PatchError("Binary is already patched")

    plan = build_patch_plan(orig, img, pcln)
    out = bytearray(orig)

    def write_at_va(va: int, payload: bytes) -> None:
        off = img.va_to_off(va)
        if off is None or off + len(payload) > len(out):
            raise PatchError(f"Write VA {hex(va)} out of bounds")
        out[off:off + len(payload)] = payload

    # Patch 1
    write_at_va(plan.lp_je_va, b"\x90\x90")
    write_at_va(plan.lp_jmp_va, b"\xe9" + struct.pack("<i", plan.lp_patch_start_va - (plan.lp_jmp_va + 5)))
    write_at_va(plan.lp_patch_start_va, plan.p1_patch_bytes)

    # Patch 2
    write_at_va(plan.cave_va, plan.cave_stub)
    write_at_va(plan.wb_hook_va, plan.p2_hook_bytes)
    write_at_va(plan.wb_ov_mov_va, plan.p2_ov_mov_bytes)

    # Container adjustments (PE VirtualSize + clear stale Authenticode/checksum)
    if img.fmt == "PE":
        cave_end_rva = (plan.cave_va + plan.cave_total_len) - img.text_sec.va
        if cave_end_rva > img.text_sec.raw_size:
            raise PatchError("Cave end RVA exceeds .text SizeOfRawData")
        if cave_end_rva > img.text_sec.vsize and img.pe_text_vsize_off is not None:
            struct.pack_into("<I", out, img.pe_text_vsize_off, cave_end_rva)
        if img.pe_checksum_off is not None:
            struct.pack_into("<I", out, img.pe_checksum_off, 0)
        if img.pe_security_dd_off is not None:
            out[img.pe_security_dd_off:img.pe_security_dd_off + 8] = b"\x00" * 8

    patched = bytes(out)
    # Self-verify patched output before returning
    p_img = parse_binary_image(patched)
    p_pcln = parse_gopclntab(patched, p_img)
    st, info = detect_status(patched, p_img, p_pcln)
    if st != "PATCHED" or not info.get("valid"):
        raise PatchError(f"Internal self-verification failed: status={st} details={info}")
    return patched, plan


def atomic_replace_executable(target: Path, new_bytes: bytes) -> bool:
    """
    Replace `target` safely even if it is currently running on Windows.
    Returns True if a running-executable fallback rename (`.agy-fix.old`) was used.
    """
    tmp_path = target.with_name(target.name + TMP_SUFFIX)
    old_path = target.with_name(target.name + OLD_SUFFIX)

    # Clean up any leftover .old file from a previous patch if unlocked
    if old_path.exists():
        try:
            old_path.unlink()
        except OSError:
            pass

    tmp_path.write_bytes(new_bytes)
    if os.name != "nt":
        try:
            mode = target.stat().st_mode
            os.chmod(tmp_path, mode)
        except OSError:
            pass

    used_old_rename = False
    try:
        os.replace(tmp_path, target)
    except PermissionError:
        if os.name != "nt":
            tmp_path.unlink(missing_ok=True)
            raise
        # On Windows NTFS, a running .exe cannot be overwritten directly,
        # but it CAN be renamed while running so a fresh binary takes its place!
        if old_path.exists():
            # Pick a unique old name if previous .old is still held by an old process
            for i in range(1, 100):
                cand = target.with_name(f"{target.name}{OLD_SUFFIX}.{i}")
                if not cand.exists():
                    old_path = cand
                    break
        try:
            os.replace(target, old_path)
            os.replace(tmp_path, target)
            used_old_rename = True
        except Exception:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
            raise
    return used_old_rename


def find_default_binary() -> Optional[Path]:
    sysname = platform.system()
    candidates: List[Path] = []
    if sysname == "Windows":
        local_app = os.environ.get("LOCALAPPDATA", "")
        if local_app:
            candidates.append(
                Path(local_app) / "Programs" / "Antigravity" / "resources" / "bin" / "language_server.exe"
            )
        prog_files = os.environ.get("ProgramFiles", "")
        if prog_files:
            candidates.append(
                Path(prog_files) / "Antigravity" / "resources" / "bin" / "language_server.exe"
            )
    elif sysname == "Darwin":
        candidates.extend([
            Path("/Applications/Antigravity.app/Contents/Resources/bin/language_server"),
            Path.home() / "Applications" / "Antigravity.app" / "Contents" / "Resources" / "bin" / "language_server",
        ])
    else:
        candidates.extend([
            Path("/usr/share/antigravity/resources/bin/language_server"),
            Path("/opt/Antigravity/resources/bin/language_server"),
            Path.home() / ".local" / "share" / "Antigravity" / "resources" / "bin" / "language_server",
        ])

    for c in candidates:
        if c.is_file():
            return c
    return None


def resolve_target(path_arg: Optional[str]) -> Path:
    if path_arg:
        p = Path(path_arg).expanduser()
        if not p.is_file():
            raise PatchError(f"Target binary not found: {p}")
        return p
    found = find_default_binary()
    if found is None:
        raise PatchError(
            "Could not auto-detect Antigravity language_server binary; pass the path explicitly."
        )
    return found


# ---------------------------------------------------------------------------
# CLI subcommands
# ---------------------------------------------------------------------------

def cmd_status(args: argparse.Namespace) -> int:
    target = resolve_target(args.binary)
    data = target.read_bytes()
    img = parse_binary_image(data)
    pcln = parse_gopclntab(data, img)
    status, details = detect_status(data, img, pcln)
    bak = target.with_name(target.name + BACKUP_SUFFIX)

    out = {
        "binary": str(target),
        "size_bytes": len(data),
        "sha256": sha256_bytes(data),
        "status": status,
        "backup_exists": bak.is_file(),
        "backup_path": str(bak) if bak.is_file() else None,
        "details": details,
    }
    if args.json:
        print(json.dumps(out, indent=2))
    else:
        print(f"Binary : {out['binary']}")
        print(f"Size   : {out['size_bytes']:,} bytes")
        print(f"SHA-256: {out['sha256']}")
        print(f"Status : {status}")
        print(f"Backup : {bak if bak.is_file() else '(none)'}")
        for k, v in details.items():
            print(f"  {k}: {v}")
    return 0 if status in ("PATCHED", "UNPATCHED") else 1


def cmd_verify(args: argparse.Namespace) -> int:
    target = resolve_target(args.binary)
    data = target.read_bytes()
    img = parse_binary_image(data)
    pcln = parse_gopclntab(data, img)
    status, details = detect_status(data, img, pcln)
    if status != "PATCHED" or not details.get("valid"):
        print(f"VERIFY FAILED: status={status} details={details}", file=sys.stderr)
        return 1
    print(f"VERIFY OK: {target} ({details['format']} {details['arch']}) cave={details['cave_va']}")
    return 0


def cmd_patch(args: argparse.Namespace) -> int:
    target = resolve_target(args.binary)
    orig = target.read_bytes()
    img = parse_binary_image(orig)
    pcln = parse_gopclntab(orig, img)
    status, details = detect_status(orig, img, pcln)

    if status == "PATCHED":
        print(f"ALREADY PATCHED: {target} (cave={details.get('cave_va')})")
        return 0
    if status != "UNPATCHED":
        raise PatchError(f"Refusing to patch binary in state: {status}")

    patched, plan = apply_patch_bytes(orig)
    orig_sha = sha256_bytes(orig)
    patched_sha = sha256_bytes(patched)

    if args.dry_run:
        print(f"[dry-run] Would patch {target}")
        print(f"  orig_sha256   : {orig_sha}")
        print(f"  patched_sha256: {patched_sha}")
        print(f"  LogProgress   : {hex(plan.lp_func.va)} -> AppendFile {hex(plan.lp_append_file_va)}")
        print(f"  waitInBg.func1: hook={hex(plan.wb_hook_va)} -> cave={hex(plan.cave_va)} ({plan.cave_total_len}B)")
        return 0

    bak_path = target.with_name(target.name + BACKUP_SUFFIX)
    meta_path = target.with_name(target.name + META_SUFFIX)

    # Backup only when target is UNPATCHED (which we already confirmed above)
    bak_path.write_bytes(orig)
    used_old_rename = atomic_replace_executable(target, patched)

    meta = {
        "patched_at": _dt.datetime.now(_dt.timezone.utc).isoformat(),
        "binary": str(target),
        "format": img.fmt,
        "arch": img.arch,
        "orig_sha256": orig_sha,
        "patched_sha256": patched_sha,
        "backup_path": str(bak_path),
        "symbols": {
            "log_progress_va": hex(plan.lp_func.va),
            "write_file_va": hex(plan.lp_write_file_va),
            "append_file_va": hex(plan.lp_append_file_va),
            "wait_func1_va": hex(plan.wb_func.va),
            "utf8_call_va": hex(plan.wb_utf8_call_va),
            "hook_va": hex(plan.wb_hook_va),
            "ov_mov_va": hex(plan.wb_ov_mov_va),
            "cave_va": hex(plan.cave_va),
            "cave_bytes": plan.cave_total_len,
        },
    }
    meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")

    print(f"PATCHED OK: {target}")
    print(f"  Original SHA-256 : {orig_sha}")
    print(f"  Patched SHA-256  : {patched_sha}")
    print(f"  Backup saved to  : {bak_path}")
    if used_old_rename:
        print(
            "  NOTE: language_server was running; moved the running process binary to *.agy-fix.old.\n"
            "        Please completely restart Antigravity so the patched binary takes effect!"
        )
    if img.fmt == "MACHO":
        print("  NOTE (macOS): Run `codesign -f -s - <path>` if Gatekeeper rejects unsigned Mach-O binaries.")
    return 0


def cmd_restore(args: argparse.Namespace) -> int:
    target = resolve_target(args.binary)
    bak_path = target.with_name(target.name + BACKUP_SUFFIX)
    meta_path = target.with_name(target.name + META_SUFFIX)
    if not bak_path.is_file():
        raise PatchError(f"Backup file not found: {bak_path}")

    bak_bytes = bak_path.read_bytes()
    bak_sha = sha256_bytes(bak_bytes)
    if meta_path.is_file():
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            expected = meta.get("orig_sha256")
            if expected and expected != bak_sha:
                raise PatchError(
                    f"Backup SHA-256 mismatch! expected={expected}, actual={bak_sha}"
                )
        except json.JSONDecodeError:
            pass

    if args.dry_run:
        print(f"[dry-run] Would restore {bak_path} -> {target} (sha256={bak_sha})")
        return 0

    used_old_rename = atomic_replace_executable(target, bak_bytes)
    if sha256_file(target) != bak_sha:
        raise PatchError("Restored file SHA-256 verification failed")

    print(f"RESTORED OK: {target}")
    print(f"  SHA-256: {bak_sha}")
    if used_old_rename:
        print("  NOTE: language_server was running; restart Antigravity to switch back to the original binary.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="agy_logprogress_fix",
        description="Temporary binary patcher for Google Antigravity LogProgress O(T^2) disk write amplification.",
    )
    sub = p.add_subparsers(dest="command", required=True)

    for name, help_text in [
        ("status", "Inspect binary and show patch status + resolved symbol addresses"),
        ("inspect", "Alias for status"),
        ("verify", "Verify that the binary is validly patched"),
        ("patch", "Backup and patch language_server to append deltas via O_APPEND"),
        ("restore", "Restore original language_server binary from .agy-fix.bak"),
    ]:
        sp = sub.add_parser(name, help=help_text)
        sp.add_argument("binary", nargs="?", help="Path to language_server(.exe); auto-detected if omitted")
        if name in ("status", "inspect"):
            sp.add_argument("--json", action="store_true", help="Output status as JSON")
        if name in ("patch", "restore"):
            sp.add_argument("--dry-run", action="store_true", help="Check and print plan without modifying files")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command in ("status", "inspect"):
            return cmd_status(args)
        if args.command == "verify":
            return cmd_verify(args)
        if args.command == "patch":
            return cmd_patch(args)
        if args.command == "restore":
            return cmd_restore(args)
        parser.print_help()
        return 2
    except PatchError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

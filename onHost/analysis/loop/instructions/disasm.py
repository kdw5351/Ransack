"""Disassemble per-loop snapshot.bin using capstone.

The legacy pipeline received pre-formatted assembly listings inside each
`cluster_<hash>.md`. The new PinTool only dumps raw bytes via
`PIN_SafeCopy`, so we lift those bytes back into mnemonics + operands
ourselves. Everything downstream that used to grep cluster markdown files
(loop pattern matcher, algorithm shape inference, case-study generator)
consumes the structure produced here.
"""
from __future__ import annotations

import re

from ...loaders import _hex_int

BLOCK_END = re.compile(r"(?:(?:bnd|rep\w*|notrack) )*(?:l?j|ret|l?call|loop|int|sys|iret|ud2|hlt)")
MAX_BLOCK_INSTRUCTIONS = 4096

try:
    from capstone import (Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64,
                           CS_OP_MEM)
    _HAS_CS = True
except ImportError:
    _HAS_CS = False


def _md_for(mode_bits: int):
    if not _HAS_CS:
        return None
    mode = CS_MODE_64 if mode_bits == 64 else CS_MODE_32
    md = Cs(CS_ARCH_X86, mode)
    md.detail = True
    return md


def _header_address(loop: dict) -> int:
    return _hex_int(loop.get("header_int")) or _hex_int(loop.get("header"))


def detect_bitness_info(loop: dict, default: int = 32) -> tuple[int, str]:
    """Select a decode mode and identify its source for automatic runs.

    Explicit CLI overrides are handled by analyze_trace.run before detection.
    A low address alone does not establish a 32-bit image.
    """
    for field in ("bitness", "image_bitness"):
        value = loop.get(field)
        if isinstance(value, str):
            value = value.strip()
        if type(value) in (int, str) and value in (32, 64, "32", "64"):
            return int(value), field
    mode = loop.get("_process_bitness")
    if mode in (32, 64) and (mode == 64 or _header_address(loop) <= 0xffffffff):
        return mode, loop.get("_bitness_source") or "process"
    if _header_address(loop) > 0xffffffff:
        return 64, "high_va"
    return default, "default"


def detect_bitness(loop: dict, default: int = 32) -> int:
    return detect_bitness_info(loop, default)[0]


_HEX_IMM_RE = re.compile(r"(?:^|,)\s*[+-]?(0x[0-9a-f]{2,})\s*(?=,|$)", re.I)
_MOVES = {"mov", "movzx", "movsx", "movsxd", "movups", "movdqa", "movdqu",
          "movq", "movd", "movsd", "movss", "vmovups", "vmovdqa", "vmovdqu",
          "vmovdqa32", "vmovdqa64", "vmovdqu32", "vmovdqu64"}
_XOR = {"xor", "pxor", "vpxor", "xorps", "xorpd", "vpxord", "vpxorq", "vxorps", "vxorpd"}
_CALC = {"add", "sub", "imul", "mul", "div", "idiv", "inc", "dec", "neg",
         "shl", "shr", "sar", "rol", "ror", "rcl", "rcr", "and", "or", "not",
         "cmp", "test", "bswap", "xchg", "paddd", "paddq", "paddw", "paddb",
         "psubd", "psubq", "psubw", "psubb", "pmuludq", "pmulld", "pmullw",
         "pand", "por", "pandn", "vpand", "vpor", "vpandn",
         "vpaddd", "vpaddq", "vpsubd", "vpsubq"}
_READ_ONLY = {"cmp", "test", "imul", "mul", "div", "idiv"}


def _operands(mnem, text):
    # Only complete data operands can contribute literal constants.
    if "0x" not in text.lower() or BLOCK_END.match(mnem) or mnem == "xbegin":
        return ()
    return [value.lower() for value in _HEX_IMM_RE.findall(text)]


def data_immediates(decoded):
    """Recheck older decoded operands when present, retaining summary-only inputs."""
    ops = decoded.get("instructions")
    if decoded.get("immediate_source") == "data_operands" or not ops:
        return decoded.get("imm_consts") or []
    return [value for _, mnem, text in ops for value in _operands(mnem, text)]


def _record_activity(activity, mnem, ins):
    op = mnem.rsplit(" ", 1)[-1]
    if op in ("stos", "stosb", "stosw", "stosd", "stosq"):
        activity["mem_w"] += 1
    elif op in ("lods", "lodsb", "lodsw", "lodsd", "lodsq"):
        activity["mem_r"] += 1
    elif op in ("movs", "movsb", "movsw", "movsq") or (op == "movsd" and not ins.operands):
        activity["mem_r"] += 1
        activity["mem_w"] += 1
    elif op == "lea":
        activity["calc"] += 1
    elif op in _MOVES or op in _XOR or op in _CALC:
        if op in _XOR:
            activity["xor"] += 1
        elif op in _CALC:
            activity["calc"] += 1
        for i, operand in enumerate(ins.operands):
            if operand.type != CS_OP_MEM:
                continue
            if i or op not in _MOVES:
                activity["mem_r"] += 1
            if (not i and op not in _READ_ONLY) or op == "xchg":
                activity["mem_w"] += 1


def disasm_loop(loop: dict, bitness: int, *, bitness_source: str | None = None,
                engine=None) -> dict:
    """Walk capstone over the snapshot bytes. Returns:
        instructions: [(address, mnemonic, op_str), ...]
        mnemonics:    [str, ...]               (lower-case, no operands)
        apis_called:  [str, ...]               (call-targets where a symbol is known)
        imm_consts:   [hex, ...]               (>=2 hex-digit immediates)
        activity:     {mem_r, mem_w, calls, calc, xor}
                                                (same shape as legacy classifier)
    """
    snap: bytes = loop.get("_snapshot_bytes") or b""
    header_int = _header_address(loop)
    if bitness_source is None:
        automatic, source = detect_bitness_info(loop)
        bitness_source = source if automatic == bitness else "explicit"
    out = {
        "bitness": bitness,
        "bitness_source": bitness_source,
        "snapshot_issue": loop.get("snapshot_issue") or "",
        "instructions": [],
        "mnemonics":    [],
        "apis_called":  [],
        "imm_consts":   [],
        "immediate_source": "data_operands",
        # Keep small rotation counts that the immediate filter omits.
        "rot_amounts":  [],
        "activity":     {"mem_r": 0, "mem_w": 0, "calls": 0,
                          "calc": 0, "xor": 0},
        "disasm_ok":    False,
        "instruction_count_disasm": 0,
        "instruction_count_meta":   loop.get("instruction_count") or 0,
    }
    if out["snapshot_issue"] or not snap or not _HAS_CS:
        return out

    md = engine if engine is not None else _md_for(bitness)
    if md is None:
        return out

    activity = out["activity"]
    mnemonics: list[str] = []
    apis: list[str] = []
    imms: list[str] = []
    rots: set[int] = set()
    inst_list: list[tuple[int, str, str]] = []

    # Resolve indirect calls from runtime transfer records.
    refs_by_addr: dict[int, dict] = {}
    for r in (loop.get("control_transfer_refs") or []):
        addr = _hex_int(r.get("address"))
        if addr:
            refs_by_addr[addr] = r

    # Disassemble at the observed runtime address to match transfer references.
    _ref_match_seen = False
    try:
        for ins in md.disasm(snap, header_int):
            out["decoded_end"] = ins.address + ins.size
            mnem = ins.mnemonic.lower()
            if refs_by_addr and ins.address in refs_by_addr:
                _ref_match_seen = True
            op_str = ins.op_str
            mnemonics.append(mnem)
            inst_list.append((ins.address, mnem, op_str))

            # Record both directions of each 32-bit rotation.
            if mnem in ("rol", "ror", "shld", "shrd"):
                tail = op_str.rsplit(",", 1)[-1].strip()
                try:
                    n = int(tail, 0) % 32
                except ValueError:
                    n = None
                if n is not None and 0 < n < 32:
                    rots.add(n)
                    rots.add(32 - n)

            _record_activity(activity, mnem, ins)
            if mnem == "call":
                activity["calls"] += 1
                ref = refs_by_addr.get(ins.address)
                if ref and ref.get("target_symbol"):
                    sym = ref["target_symbol"]
                    if sym and sym not in apis:
                        apis.append(sym)

            imms.extend(_operands(mnem, op_str))

        out["disasm_ok"] = True
        # Unmatched references may indicate an incorrect disassembly base.
        if refs_by_addr and not _ref_match_seen:
            import sys
            print(
                "[disasm] WARNING: %d control_transfer_refs present but no "
                "disassembled address matched any ref key. Check that "
                "loop['header_int'] is the runtime IP (got 0x%x), not a "
                "file offset or ImageBase-relative RVA."
                % (len(refs_by_addr), header_int),
                file=sys.stderr,
            )
    except Exception:
        # Retain partial decoding for diagnostics.
        pass

    out["instructions"]            = inst_list
    out["mnemonics"]               = mnemonics
    out["apis_called"]             = apis
    out["imm_consts"]              = imms
    out["rot_amounts"] = sorted(rots)
    out["instruction_count_disasm"] = len(inst_list)
    return out


def render_listing(loop: dict, max_lines: int = 32) -> str:
    """One-line-per-insn ASCII listing for the case-study Markdown."""
    insts = (loop.get("_disasm") or {}).get("instructions") or []
    lines = []
    for addr, mnem, op in insts[:max_lines]:
        lines.append(f"  0x{addr:08x}  {mnem:<7s} {op}")
    if len(insts) > max_lines:
        lines.append(f"  ... ({len(insts) - max_lines} more)")
    return "\n".join(lines)

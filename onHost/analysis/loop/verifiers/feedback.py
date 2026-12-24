"""Observe loop-carried block structure independently of any cipher label."""
import re

from ..loop_evidence import _cycle, _number


_REGS = frozenset("eax ebx ecx edx esi edi ebp".split())
_SAVED = _REGS - {"eax", "ecx", "edx"}
_BYTE = {r + part: ("e" + r + "x", i)
         for r in "abcd" for i, part in enumerate("lh")}
_WIDTH = {"byte": 1, "word": 2, "dword": 4}
_ADDRESS = re.compile(r"\[(e\w\w)(?: ([+-]) (0x[0-9a-f]+|\d+))?\]")


class _Incomplete(Exception):
    pass


def _require(ok):
    if not ok:
        raise _Incomplete


def _span(transfers):
    """Match one ordered, contiguous, byte-for-byte transfer."""
    _require(transfers)
    first_src, first_dst = min(transfers, key=lambda row: row[1])
    count = len(transfers)
    expected = {((first_src[0], first_src[1]+i), (first_dst[0], first_dst[1]+i))
                for i in range(count)}
    _require(len(expected) == count and set(transfers) == expected)
    return first_src, first_dst, count


class _Frame:
    def __init__(self):
        self.pointers = {r: (r, 0) for r in _REGS}
        self.loads = {}
        self.arguments = set()
        self.before, self.after, self.saved = [], [], []
        self.call = None

    def address(self, expr):
        match = _ADDRESS.fullmatch(expr)
        _require(match and match[1] in self.pointers)
        base, off = self.pointers[match[1]]
        return base, off + (-1 if match[2] == "-" else 1) * int(match[3] or "0", 0)

    def memory(self, operand):
        width, _, expr = operand.partition(" ptr ")
        _require(width in _WIDTH)
        return self.address(expr), _WIDTH[width]

    def transfer(self, target, src, rows):
        (dest, off), width = self.memory(target)
        reg, sub = _BYTE.get(src, (src, 0))
        _require(reg in self.loads and (width == 1 if src in _BYTE else width == 4))
        (base, begin), size = self.loads[reg]
        _require(sub + width <= size)
        rows.extend(((base, begin+sub+i), (dest, off+i)) for i in range(width))

    def apply(self, pc, op, text):
        dst, _, src = text.partition(", ")
        if op in ("nop", "test", "cmp"):
            return
        if op == "call":
            _require(self.call is None and _number(text) > 0 and self.before)
            self.call = pc, _number(text)
            self.pointers = {k: v for k, v in self.pointers.items() if k in _SAVED}
            self.loads.clear()
        elif op == "push" and self.call is None:
            if dst in self.pointers:
                self.arguments.add(self.pointers[dst])
        elif op == "xor" and " ptr " in dst:
            _require(not self.saved)
            self.transfer(dst, src, self.after if self.call else self.before)
        elif op == "mov" and " ptr " in dst:
            _require(self.after)
            self.transfer(dst, src, self.saved)
        elif op == "add" and self.saved and dst.startswith("dword ptr ["):
            # An unrelated progress counter must not alter a tracked address.
            match = _ADDRESS.fullmatch(dst[10:])
            _require(match and match[1] not in self.pointers)
        elif op == "add" and dst == "esp" and self.call:
            _require(_number(src) > 0 and _number(src) % 4 == 0)
        elif dst in _REGS:
            ptr = loaded = None
            if op in ("mov", "movzx") and " ptr " in src:
                loaded = self.memory(src)
                _require((op == "mov") == (loaded[1] == 4))
            elif op == "mov" and src in _REGS:
                ptr, loaded = self.pointers.get(src), self.loads.get(src)
            elif op == "lea":
                ptr = self.address(src)
            elif op == "add" and dst in self.pointers and _number(src) > 0:
                base, off = self.pointers[dst]
                ptr = base, off + _number(src)
            else:
                _require(op in ("xor", "sub") and dst == src)
            self.pointers.pop(dst, None)
            self.loads.pop(dst, None)
            if ptr:
                self.pointers[dst] = ptr
            if loaded:
                self.loads[dst] = loaded
        else:
            raise _Incomplete

    def proof(self, prefix):
        prior, block, width = _span(self.before)
        history, output, size = _span(self.after)
        _require(width == size and width >= 4 and width % 4 == 0)
        _require(_span(self.saved) == (block, history, width))
        _require({block, output} <= self.arguments)
        _require(block[0] == history[0] and abs(block[1]-history[1]) >= width)
        _require({prior[0], block[0], output[0]} <= _SAVED)
        _require(len({prior[0], block[0], output[0]}) == 3)
        _require(self.pointers.get(prior[0]) == (output[0], output[1] - prior[1]))
        _require(self.pointers.get(output[0]) == (output[0], width))
        _require(self.pointers.get(block[0]) == (block[0], 0))
        for _, op, args in prefix:
            dst = args.partition(", ")[0]
            if op.startswith("j") or op in ("cmp", "test", "nop"):
                continue
            root = _BYTE.get(dst, (dst, 0))[0]
            if root in ("ax", "bx", "cx", "dx", "si", "di", "bp"):
                root = "e" + root
            _require(root not in (prior[0], output[0], block[0]))
            _require(op in ("mov", "movzx", "inc", "dec", "add", "sub"))
            if " ptr " in dst and (match := _ADDRESS.fullmatch(dst.partition(" ptr ")[2])):
                if match[1] == history[0]:
                    (base, offset), count = self.memory(dst)
                    _require(offset + count <= history[1] or offset >= history[1] + width)
        pc, target = self.call
        return dict(name="Paired XOR feedback around a call", form="double_feedback",
                    status="inferred", scope="block structure", block_bytes=width,
                    call_pc=pc, call_target=target,
                    evidence=f"Two {width}-byte XOR spans around a direct call. "
                             "The output pointer is carried forward and the input buffer "
                             "is copied to the second feedback slot after the call. "
                             "Callee behavior and runtime buffer contents are unverified.")


def observe(loop):
    """Return a single structural witness from a contiguous 32-bit loop path."""
    if not isinstance(loop, dict):
        return None
    decoded = loop.get("_disasm")
    if not isinstance(decoded, dict) or decoded.get("bitness") != 32:
        return None
    ops = decoded.get("instructions")
    if not isinstance(ops, (list, tuple)) or not 6 <= len(ops) <= 1024:
        return None
    try:
        if not all(isinstance(row, (tuple, list)) and len(row) == 3
                   and type(row[0]) is int and isinstance(row[1], str)
                   and isinstance(row[2], str) for row in ops):
            return None
        if not any(op == "call" for _, op, _ in ops):
            return None
        cycle = _cycle(loop)
        _require(len(cycle) == len(ops) and cycle[-1][1].startswith(("j", "loop")))
        _require(sum(op == "call" for _, op, _ in cycle) == 1)
        call = next(i for i, row in enumerate(cycle) if row[1] == "call")
        start = max((i+1 for i, row in enumerate(cycle[:call]) if row[1].startswith("j")), default=0)
        _require(start < call)
        end = max(pc for pc, op, _ in cycle[start:-1] if op not in ("nop", "test", "cmp"))
        for _, op, arg in cycle[:start]:
            if op.startswith("j"):
                _require(op != "jmp" and not cycle[start][0] < _number(arg) <= end)
        for ref in loop.get("control_transfer_refs") or ():
            _require(isinstance(ref, dict))
            if _number(ref.get("address")) == cycle[call][0]:
                _require(not ref.get("multiple_targets") and ref.get("kind") == "call")
                if ref.get("target_address") is not None:
                    _require(_number(ref["target_address"]) == _number(cycle[call][2]))
        frame = _Frame()
        for pc, op, text in cycle[start:-1]:
            frame.apply(pc, op, text)
        return frame.proof(cycle[:start])
    except (_Incomplete, ValueError, TypeError, IndexError, KeyError):
        return None
